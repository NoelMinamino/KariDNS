#define OPENSSL_SUPPRESS_DEPRECATED 1
#define STATIC_TEST
#include "dns_snapshot_rcu.h"
#include "dns_dynamic_update.h"
#include "dns_notify.h"
#include "dns_server_internal.h"
#include "dns_catalog_zone.h"
#include "dns_zone_parser.h"
#include "dns_long_work.h"
#include "dns_zone_image.h"
#include "dns_wire.h"
#include "dns_utils.h"
#include "dns_said_once.h"
#include "dns_tsig_acl.h"
#include "dns_query_engine.h"
#include "dns_alias.h"
#include "dns_store.h"          /* (the constants of the store's records; the lookup reaches the store through g_dbdir) */
#include "dns_xfr_state.h"      /* (0.7 P4: the key of a received settings text, inline: no object of it is linked) */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdatomic.h>
#include <pthread.h>
#include "dns_thread_name.h"
#include <sched.h>
#include "dns_log.h"
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif

pthread_mutex_t g_zone_db_rebuild_lock = PTHREAD_MUTEX_INITIALIZER;

// Protected by g_zone_db_rebuild_lock
pending_coo_t *g_pending_coo = NULL;
int g_pending_coo_count = 0;
int g_pending_coo_capacity = 0;

_Atomic(zone_db_snapshot_t *) g_zone_db_active = ATOMIC_VAR_INIT(NULL);
_Atomic uint64_t g_zone_db_rebuild_gen = ATOMIC_VAR_INIT(0);
_Atomic uint32_t g_zone_notify_pending = ATOMIC_VAR_INIT(0);
_Atomic bool g_zone_notify_delayed;       /* (dns_server_internal.h) */

zone_db_snapshot_t *acquire_zone_snapshot(void) {
  return atomic_load_explicit(&g_zone_db_active, memory_order_acquire);
}

void retain_zone_snapshot(zone_db_snapshot_t *snap) {
  if (snap) {
    atomic_fetch_add_explicit(&snap->reader_count, 1, memory_order_acquire);
  }
}

/* worker_ctx_t を持たないスレッド用。load から参照獲得までを読み取り区間で守る。
 * 区間の外で load すると、retain する前に GC スレッドが epoch 待ちと
 * reader_count == 0 の確認を通り抜けて解放できてしまう。*/
zone_db_snapshot_t *acquire_retained_zone_snapshot(void) {
  rcu_aux_read_lock();
  zone_db_snapshot_t *snap = acquire_zone_snapshot();
  retain_zone_snapshot(snap);
  rcu_aux_read_unlock();
  return snap;
}

void release_zone_snapshot(zone_db_snapshot_t *snap) {
  if (snap) {
    int old = atomic_load_explicit(&snap->reader_count, memory_order_relaxed);
    while (old > 0) {
      if (atomic_compare_exchange_weak_explicit(&snap->reader_count, &old, old - 1,
                                                memory_order_release, memory_order_relaxed)) {
        break;
      }
    }
  }
}

zone_config_t *find_zone_config_in_view(server_config_t *cfg,
                                        const char *view_name,
                                        const char *domain) {
  if (!cfg || !domain) return NULL;
  if (cfg->views) {
    for (view_config_t *v = cfg->views; v; v = v->next) {
      if (view_name && view_name[0] != '\0' && strcasecmp(v->name, view_name) != 0) continue;
      zone_config_t *z = view_find_zone_config(v, domain);
      if (z) return z;
      /* a zone this view shares with an earlier one (zone { in-view }): the zone that holds the data, the owner's.  The ACLs of the shared
       * zone are looked up with the view's name (dns_tsig_acl.c), so the caller gets the data settings here. */
      zone_config_t *stub = view_find_in_view(v, domain);
      if (stub) return stub->ext->iv->target;
      if (view_name && view_name[0] != '\0') return NULL;
    }
  } else {
    for (zone_config_t *z = cfg->zones; z; z = z->next) {
      if (domain_names_match_ci(z->domain, domain)) return z;
    }
  }
  return NULL;
}

/* 0.7 (NSD gap 5): remember z as the zone { } of e in the configuration with token tok (zone_zcfg_cached() reads it).  Any thread may call it, with no lock: the one that
 * moves the token from an older value to ZONE_ZCFG_BUSY writes the pointer, then the token (the release fence orders BUSY before the pointer for a reader that sees the new
 * pointer, as a seqlock's writer); a thread that finds a token as new as its own, or BUSY, leaves the pair as it is.  The token only grows, so a reader of an older
 * configuration (during a reload) never puts its pointer back over a newer one, and it never matches a reader of another configuration. */
void zone_zcfg_remember(zone_db_entry_t *e, uint64_t tok, const zone_config_t *z) {
  uint64_t cur = atomic_load_explicit(&e->zcfg_token, memory_order_relaxed);
  if (cur >= tok) return;                       /* (BUSY is UINT64_MAX) */
  if (!atomic_compare_exchange_strong_explicit(&e->zcfg_token, &cur, ZONE_ZCFG_BUSY, memory_order_relaxed, memory_order_relaxed)) return;
  atomic_thread_fence(memory_order_release);
  atomic_store_explicit(&e->zcfg, z, memory_order_relaxed);
  atomic_store_explicit(&e->zcfg_token, tok, memory_order_release);
}

/* ------------------------------------------------------------------------------------------------------------- */
/* The zone directory (D1a): the index of a view, its elements, and what is thrown away when they change         */
/* ------------------------------------------------------------------------------------------------------------- */

/* the name of a zone without its trailing dot(s): the key of the index.  "." and "" are the root zone (length 0). */
static size_t zone_key_len(const char *name) {
  size_t len = strlen(name), bare;
  while ((bare = dns_name_len_no_root(name, len)) != len) len = bare;
  return len;
}

/* the hash of a zone name in the index (and in the registry): FNV-1a of the name without its trailing dot(s), case folded.  What
 * a lookup by a suffix of a query name (calc_fnv1a_strn(cursor, remaining)) computes for the same zone. */
static inline uint32_t zdir_name_hash(const char *name) {
  return calc_fnv1a_strn(name, zone_key_len(name));
}

static void zone_entry_unref(zone_db_entry_t *e);
static unsigned zref_labels(const char *name, size_t len);

/* the table's depth (zdir_tab.dmax) covers e: raised before e is put in a slot, so a reader that loads the slot and then reads dmax
 * sees the new depth; a reader that read dmax first and so does not probe the deeper suffix is one that ran before the insertion */
static void zdir_tab_cover(zdir_tab_t *t, const zdir_elem_t *e) {
  const unsigned d = zref_labels(e->name, e->klen);
  if (d > atomic_load_explicit(&t->dmax, memory_order_relaxed)) atomic_store_explicit(&t->dmax, d, memory_order_release);
}

/* a removed slot: readers walk over it; a real element is never at this address */
static zdir_elem_t zdir_tomb_obj;
#define ZDIR_TOMB (&zdir_tomb_obj)
#define ZDIR_F_GARB 0x8000u      /* the element is on a garbage list (set by garb_elem()): it is put there once */
/* every ZDIR_F_* flag has a bit of its own (the sum of single bits is their union only when no two of them are the same); a new flag is added to ZDIR_F_LIST, dns_server_internal.h */
#define ZDIR_F_LIST_ ZDIR_F_LIST, ZDIR_F_GARB
#define ZDIR_F_SUM_(a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p) ((a) + (b) + (c) + (d) + (e) + (f) + (g) + (h) + (i) + (j) + (k) + (l) + (m) + (n) + (o) + (p))
#define ZDIR_F_OR_(a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p) ((a) | (b) | (c) | (d) | (e) | (f) | (g) | (h) | (i) | (j) | (k) | (l) | (m) | (n) | (o) | (p))
#define ZDIR_F_APPLY_(m, ...) m(__VA_ARGS__)
_Static_assert(ZDIR_F_APPLY_(ZDIR_F_SUM_, ZDIR_F_LIST_) == ZDIR_F_APPLY_(ZDIR_F_OR_, ZDIR_F_LIST_) && ZDIR_F_APPLY_(ZDIR_F_OR_, ZDIR_F_LIST_) <= 0xFFFFu,
               "two ZDIR_F_* flags share a bit, or one does not fit in zdir_elem_t.flags");
/* an element that leaves the index goes to the garbage when only the index and the old snapshots know it: a directory-owned one.  (A registry one that left the registry is in rv->removes, which puts it there
 * with the next delta: a catalog change that gives its name to a member before that must not, the queue would hold freed memory) */
static inline bool zdir_goes_to_garbage(const zdir_elem_t *e) { return (e->kind & ZDIR_K_OWNED) != 0; }
#define ZDIR_MIN_CAP 64u

static zdir_tab_t *zdir_tab_new(size_t cap) {
  zdir_tab_t *t = calloc(1, sizeof(*t) + cap * sizeof(_Atomic(zdir_elem_t *)));    /* NULL pointers are all-zero bits */
  if (!t) return NULL;
  t->cap = cap;
  t->mask = cap - 1;
  return t;
}

/* the element with this key in the table (hash = calc_fnv1a_strn(key, klen)); no lock: slots are read with acquire, an element is
 * written before it is put in a slot */
static zdir_elem_t *zdir_tab_find(const zdir_tab_t *t, uint32_t hash, const char *key, size_t klen) {
  size_t i = hash & t->mask;
  for (;;) {
    zdir_elem_t *s = atomic_load_explicit(&t->slot[i], memory_order_acquire);
    if (!s) return NULL;
    if (s != ZDIR_TOMB && s->hash == hash && s->klen == klen && dns_ascii_ncase_eq(s->name, key, klen)) return s;
    i = (i + 1) & t->mask;
  }
}

static inline const zdir_tab_t *zdir_tab_of(const view_snapshot_t *view) {
  return (view && view->dir) ? atomic_load_explicit(&view->dir->tab, memory_order_acquire) : NULL;
}

static zdir_t *zdir_new(void) {
  zdir_t *d = calloc(1, sizeof(*d));
  if (d) atomic_init(&d->refs, 1);
  return d;
}

static void zdir_ref(zdir_t *d) {
  atomic_fetch_add_explicit(&d->refs, 1, memory_order_relaxed);
}

/* give back one reference of an entry that the directory kept; the last one frees the entry */
static void zdir_entry_unref(zone_db_entry_t *en) {
  if (atomic_fetch_sub_explicit(&en->snapshot_refs, 1, memory_order_acq_rel) == 1) {
    syslog(LOG_DEBUG, "[GC] Freeing deleted zone '%s'", en->domain);   /* one line per zone: a bulk replace of 100k zones is not an INFO event */
    free_zone_db_entry(en);
  }
}

/* A directory-owned element: what it holds of its entry is released with it (unless the entry is borrowed). */
zone_ext_shared_t g_zdir_no_settings;
static void zdir_elem_release(zdir_elem_t *e) {
  zone_db_entry_t *en = atomic_load_explicit(&e->entry, memory_order_relaxed);
  if (en && !(e->kind & ZDIR_K_BORROWED)) zdir_entry_unref(en);
  free(e->digest);
  free(atomic_load_explicit(&e->apex, memory_order_relaxed));
  zone_ext_shared_unref(zdir_settings(e, NULL));
  free(e);
}

/* the last view that listed the directory is gone: nobody can reach it, and the elements it owns go with it (the registry's and
 * the ones that were taken out earlier are not in its table or are not its to free). */
static void zdir_unref(zdir_t *d) {
  if (!d || atomic_fetch_sub_explicit(&d->refs, 1, memory_order_acq_rel) != 1) return;
  zdir_tab_t *t = atomic_load_explicit(&d->tab, memory_order_relaxed);
  burst_yield_t by = BURST_YIELD_INIT;
  for (size_t i = 0; t && i < t->cap; i++) {
    zdir_elem_t *e = atomic_load_explicit(&t->slot[i], memory_order_relaxed);
    if (!e || e == ZDIR_TOMB) continue;
    burst_yield(&by);
    if (e->kind & ZDIR_K_OWNED) {
      if (e->flags & ZDIR_F_GARB) continue;
      zdir_elem_release(e);
    }
  }
  free(t);
  free(atomic_load_explicit(&d->tick, memory_order_relaxed));
  free(d);
}

/* ---- the garbage lists: under g_zone_db_rebuild_lock.  g_garb collects what is taken out between two publications; the
 * publication hands it to the snapshot it retires (gc_retire_locked()). ---- */
static zdir_garbage_t g_garb;

/* D1a: the garbage entries (zdir_gent_t) that a summary, a cold commit or an apex replacement adds make no delta of their own, so a loader that sends nothing
 * but summaries with a new serial would pile them up until some other change publishes a snapshot (which hands them to it, gc_retire_locked()).  They are
 * counted; at GARB_ENTS_MAX dbreg_pending_count() says "publish" and dbreg_garbage_due() says it is due now: the ingest thread publishes after the job that crossed the
 * bound, not at the pace of the delta interval, and the publication hands the entries to the snapshot it retires.  What can be pending is the bound plus what the jobs
 * in flight add before the thread looks (a few); entries are small (an apex block is at most ZDIR_APEX_MAX). */
#define GARB_ENTS_MAX 1024
static size_t g_garb_n;                        /* under g_zone_db_rebuild_lock */
static _Atomic bool g_garb_force;

bool dbreg_garbage_due(void) { return atomic_load_explicit(&g_garb_force, memory_order_acquire); }
static _Atomic uint64_t g_garb_forced;          /* how many times the bound was passed (a publication was due) */
uint64_t dbreg_garbage_forced(void) { return atomic_load_explicit(&g_garb_forced, memory_order_relaxed); }

static void garb_ent_push_locked(zdir_gent_t *gent) {
  gent->next = g_garb.ents;
  g_garb.ents = gent;
  if (++g_garb_n >= GARB_ENTS_MAX && !atomic_exchange_explicit(&g_garb_force, true, memory_order_acq_rel)) atomic_fetch_add_explicit(&g_garb_forced, 1, memory_order_relaxed);
}

static void garb_elem(zdir_garbage_t *g, zdir_elem_t *e) {
  if (e->flags & ZDIR_F_GARB) return;
  e->flags |= ZDIR_F_GARB;
  e->next = g->elems;
  g->elems = e;
}

static void garb_free(zdir_garbage_t *g) {
  burst_yield_t by = BURST_YIELD_INIT;
  for (zdir_elem_t *e = g->elems, *nx; e; e = nx) {
    nx = e->next;
    burst_yield(&by);
    zdir_elem_release(e);
  }
  for (zdir_tab_t *t = g->tabs, *nx; t; t = nx) {
    nx = t->gnext;
    free(t);
  }
  for (zdir_tick_t *t = g->ticks, *nx; t; t = nx) {
    nx = t->gnext;
    free(t);
  }
  for (zdir_gent_t *n = g->ents, *nx; n; n = nx) {
    nx = n->next;
    if (n->entry) zdir_entry_unref(n->entry);
    zone_ext_shared_unref(n->sh_old);
    free(n->apex_old);
    free(n);
  }
  memset(g, 0, sizeof(*g));
}

/* ---- the snapshots that were retired and are not drained yet, oldest first.  What a snapshot keeps in its garbage list is freed
 * when it and every older snapshot have been drained: a reader that holds an older snapshot (a transfer, a control command) can
 * have got a pointer to it from the shared directory.
 * R1 (0.7, K-1): ONE reclaim thread per process owns the queue (gc_reclaim_thread()).  It releases the views of each queued snapshot
 * as soon as nobody reads it any more, and frees the drained snapshots at the head, in order, with their garbage.  Nothing caps the
 * queue and no reader is cut off: a snapshot that waits longer than GC_WARN_MS is reported, at most once a minute (gc_warn_stuck()),
 * and karictl status / stats show the queue (gc_reclaim_stats()). ---- */
static pthread_mutex_t g_gc_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_gc_cond;                 /* the reclaim thread waits on it (CLOCK_MONOTONIC); signalled when a snapshot is queued */
static pthread_once_t g_gc_cond_once = PTHREAD_ONCE_INIT;
static zone_db_snapshot_t *g_gc_head, *g_gc_tail;
static _Atomic size_t g_gc_count;                /* snapshots in the queue (written under g_gc_lock) */
static _Atomic bool g_gc_running;                /* the reclaim thread runs or has been claimed to start (written under g_gc_lock) */
static zone_db_snapshot_t *g_gc_releasing;       /* the snapshot whose views the thread is releasing outside the lock (g_gc_lock) */
static _Atomic size_t g_zone_retire_count;            /* nodes on the zone-version retire stack (g_zone_retire_head), allocated and not freed yet */
static bool g_gc_cond_ready;

static void gc_cond_init(void) {
  g_gc_cond_ready = true;
  pthread_condattr_t a;
  pthread_condattr_init(&a);
  pthread_condattr_setclock(&a, CLOCK_MONOTONIC);
  pthread_cond_init(&g_gc_cond, &a);
  pthread_condattr_destroy(&a);
}

/* old is replaced by the snapshot that was just published (the rebuild lock is held): it takes the garbage so far and joins the queue.
 * The caller starts the reclaim thread afterwards if it does not run (gc_start_pending(), outside the rebuild lock). */
static void gc_retire_locked(zone_db_snapshot_t *old) {
  old->garb = g_garb;
  memset(&g_garb, 0, sizeof(g_garb));
  g_garb_n = 0;
  atomic_store_explicit(&g_garb_force, false, memory_order_release);
  old->gc_next = NULL;
  old->gc_drained = false;
  old->gc_retired_ms = burst_now_ms();
  pthread_once(&g_gc_cond_once, gc_cond_init);
  pthread_mutex_lock(&g_gc_lock);
  old->gc_queued = true;
  if (g_gc_tail) g_gc_tail->gc_next = old;
  else g_gc_head = old;
  g_gc_tail = old;
  atomic_store_explicit(&g_gc_count, atomic_load_explicit(&g_gc_count, memory_order_relaxed) + 1, memory_order_relaxed);
  pthread_cond_signal(&g_gc_cond);
  pthread_mutex_unlock(&g_gc_lock);
}

/* ---- writers: change the index of a directory in place (g_zone_db_rebuild_lock held) ---- */

/* room for `extra` more elements without a rebuild of the table (the load factor stays at or below one half, tombstones counted);
 * otherwise the elements move to a new table, which replaces the old one for new readers; the old one is garbage.  false: out of memory. */
static bool zdir_reserve(zdir_t *d, size_t extra) {
  zdir_tab_t *old = atomic_load_explicit(&d->tab, memory_order_relaxed);
  if (old && (d->used + extra) * 2 <= old->cap) return true;
  size_t live = atomic_load_explicit(&d->live, memory_order_relaxed) + extra, cap = ZDIR_MIN_CAP;
  while (cap < live * 2) cap <<= 1;
  zdir_tab_t *nt = zdir_tab_new(cap);
  if (!nt) return false;
  size_t n = 0;
  burst_yield_t by = BURST_YIELD_INIT;
  for (size_t i = 0; old && i < old->cap; i++) {
    zdir_elem_t *e = atomic_load_explicit(&old->slot[i], memory_order_relaxed);
    if (!e || e == ZDIR_TOMB) continue;
    burst_yield(&by);
    size_t j = e->hash & nt->mask;
    while (atomic_load_explicit(&nt->slot[j], memory_order_relaxed)) j = (j + 1) & nt->mask;
    zdir_tab_cover(nt, e);
    atomic_store_explicit(&nt->slot[j], e, memory_order_relaxed);
    n++;
  }
  atomic_store_explicit(&d->tab, nt, memory_order_release);
  if (old) {
    old->gnext = g_garb.tabs;
    g_garb.tabs = old;
  }
  d->used = n;
  return true;
}

static void zdir_count_flags(zdir_t *d, const zdir_elem_t *e, int delta) {
  if (e->kind & ZDIR_K_STATIC) atomic_fetch_add_explicit(&d->n_static, (size_t)(ptrdiff_t)delta, memory_order_relaxed);
  if (e->kind & ZDIR_K_SHARED) atomic_fetch_add_explicit(&d->n_shared, (size_t)(ptrdiff_t)delta, memory_order_relaxed);
  atomic_fetch_add_explicit(&d->live, (size_t)(ptrdiff_t)delta, memory_order_relaxed);
}

/* put e in the index (zdir_reserve() was called for it).  An element with the same name is replaced by it, in one store, so a reader sees
 * the old or the new; the replaced one is returned (NULL: none).  e itself already there: nothing happens. */
static zdir_elem_t *zdir_insert(zdir_t *d, zdir_elem_t *e) {
  zdir_tab_t *t = atomic_load_explicit(&d->tab, memory_order_relaxed);
  size_t i = e->hash & t->mask, tomb = (size_t)-1;
  for (;;) {
    zdir_elem_t *s = atomic_load_explicit(&t->slot[i], memory_order_relaxed);
    if (!s) break;
    if (s == ZDIR_TOMB) {
      if (tomb == (size_t)-1) tomb = i;
    } else if (s == e) {
      return NULL;
    } else if (s->hash == e->hash && s->klen == e->klen && dns_ascii_ncase_eq(s->name, e->name, e->klen)) {
      zdir_tab_cover(t, e);
      atomic_store_explicit(&t->slot[i], e, memory_order_release);
      zdir_count_flags(d, s, -1);
      zdir_count_flags(d, e, 1);
      return s;
    }
    i = (i + 1) & t->mask;
  }
  if (tomb != (size_t)-1) {
    i = tomb;
  } else {
    d->used++;
  }
  zdir_tab_cover(t, e);
  atomic_store_explicit(&t->slot[i], e, memory_order_release);
  zdir_count_flags(d, e, 1);
  return NULL;
}

/* take e out of the index (it stays valid for the readers that have it).  false: it was not in it. */
static bool zdir_remove(zdir_t *d, zdir_elem_t *e) {
  zdir_tab_t *t = atomic_load_explicit(&d->tab, memory_order_relaxed);
  if (!t) return false;
  size_t i = e->hash & t->mask;
  for (;;) {
    zdir_elem_t *s = atomic_load_explicit(&t->slot[i], memory_order_relaxed);
    if (!s) return false;
    if (s == e) {
      atomic_store_explicit(&t->slot[i], ZDIR_TOMB, memory_order_release);
      zdir_count_flags(d, e, -1);
      return true;
    }
    i = (i + 1) & t->mask;
  }
}

/* the element of this name in the directory of a writer (the lookup of a reader, for a directory instead of a view) */
static zdir_elem_t *zdir_lookup(const zdir_t *d, const char *name) {
  const zdir_tab_t *t = d ? atomic_load_explicit(&d->tab, memory_order_acquire) : NULL;
  if (!t) return NULL;
  size_t klen = zone_key_len(name);
  return zdir_tab_find(t, calc_fnv1a_strn(name, klen), name, klen);
}

/* the control thread's tick looks at the element: its entry is a secondary or a catalog member (zone_entry_ticks()), and the element is not shared from another view.
 * The kind of the entry decides, never a flag that another meaning can clear.  The entry of an element in the index changes when the registry replaces it (the delta
 * rebuilds the list from the index then: dplan_db() full_tick from rv->repl), when a primary is taken out of memory (NULL: a primary never ticks, and a secondary or a
 * catalog member is never taken out), and when an element that is out of memory gets an entry again in dbreg_commit(): a zone that became a secondary in the database
 * meanwhile sets rv->tick_full, which makes the next delta rebuild the list as well.  (Elements of the store are primaries and are not in the index.)  A directory-owned
 * element (a zone { } secondary, a catalog member) keeps the entry it was made with. */
static inline bool zdir_ticks(const zdir_elem_t *e) {
  const zone_db_entry_t *en = (e->kind & ZDIR_K_SHARED) ? NULL : zdir_entry(e);
  return en && zone_entry_ticks(en);
}

static int cmp_ptr(const void *a, const void *b) {
  const void *x = *(const void *const *)a, *y = *(const void *const *)b;
  return x < y ? -1 : x > y;
}

static bool ptr_in_sorted(zdir_elem_t *const *arr, size_t n, const zdir_elem_t *p) {
  size_t lo = 0, hi = n;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2;
    if (arr[mid] == p) return true;
    if (arr[mid] < p) lo = mid + 1;
    else hi = mid;
  }
  return false;
}

/* The tick list of a directory after a change: the ticking elements of the old list (or, without one, of the table) minus the elements
 * of rem (sorted) plus the ticking ones of add.  *out: the new list, NULL when nothing ticks any more.  false: out of memory. */
static bool zdir_tick_make(const zdir_t *d, bool from_table, zdir_elem_t *const *rem, size_t nrem, zdir_elem_t *const *add, size_t nadd,
                           zdir_tick_t **out) {
  const zdir_tick_t *ot = atomic_load_explicit(&d->tick, memory_order_relaxed);
  const zdir_tab_t *tab = atomic_load_explicit(&d->tab, memory_order_relaxed);
  size_t cap = nadd + (from_table ? 0 : (ot ? ot->n : 0));
  for (size_t i = 0; from_table && tab && i < tab->cap; i++) {      /* (one pass to size the list: not a pointer per slot of the index) */
    zdir_elem_t *e = atomic_load_explicit(&tab->slot[i], memory_order_relaxed);
    if (e && e != ZDIR_TOMB && zdir_ticks(e)) cap++;
  }
  *out = NULL;
  zdir_tick_t *nt = malloc(sizeof(*nt) + (cap ? cap : 1) * sizeof(zdir_elem_t *));
  if (!nt) return false;
  nt->gnext = NULL;
  size_t n = 0;
  if (from_table) {
    for (size_t i = 0; tab && i < tab->cap; i++) {
      zdir_elem_t *e = atomic_load_explicit(&tab->slot[i], memory_order_relaxed);
      if (e && e != ZDIR_TOMB && zdir_ticks(e) && !(nrem && ptr_in_sorted(rem, nrem, e))) nt->e[n++] = e;
    }
  } else {
    for (size_t i = 0; ot && i < ot->n; i++)
      if (!(nrem && ptr_in_sorted(rem, nrem, ot->e[i]))) nt->e[n++] = ot->e[i];
  }
  for (size_t i = 0; i < nadd; i++)
    if (zdir_ticks(add[i])) nt->e[n++] = add[i];
  /* a list made from the index is in the order of the configuration (zone { } blocks, catalog members), then the others: refreshes start in
   * this order, and transfers-per-ns lets only some of them run at once (the slot order of the index would make it depend on the names' hashes) */
  if (from_table && n > 1) qsort(nt->e, n, sizeof(nt->e[0]), zdir_listing_cmp);
  nt->n = n;
  if (n == 0 && !ot) {
    free(nt);
    return true;
  }
  *out = nt;
  return true;
}

/* publish a tick list made by zdir_tick_make() (NULL: the list is empty now); the old one is garbage */
static void zdir_tick_publish(zdir_t *d, zdir_tick_t *nt) {
  zdir_tick_t *ot = atomic_load_explicit(&d->tick, memory_order_relaxed);
  atomic_store_explicit(&d->tick, nt, memory_order_release);
  if (ot) {
    ot->gnext = g_garb.ticks;
    g_garb.ticks = ot;
  }
}

/* ---- readers ---- */

void zdir_iter_init(zdir_iter_t *it, const view_snapshot_t *view) {
  it->tab = zdir_tab_of(view);
  it->i = 0;
}

zdir_elem_t *zdir_iter_next(zdir_iter_t *it) {
  while (it->tab && it->i < it->tab->cap) {
    zdir_elem_t *e = atomic_load_explicit(&it->tab->slot[it->i++], memory_order_acquire);
    if (e && e != ZDIR_TOMB) return e;
  }
  return NULL;
}

int zdir_listing_cmp(const void *a, const void *b) {
  const zdir_elem_t *x = *(zdir_elem_t *const *)a, *y = *(zdir_elem_t *const *)b;
  bool xo = (x->kind & ZDIR_K_OWNED) != 0, yo = (y->kind & ZDIR_K_OWNED) != 0;
  if (xo != yo) return xo ? -1 : 1;
  if (!xo || x->source_id == y->source_id) return 0;
  return x->source_id < y->source_id ? -1 : 1;
}

size_t zdir_iter_slots(const zdir_iter_t *it) {
  return it->tab ? it->tab->cap : 0;
}

zdir_elem_t *zdir_iter_at(const zdir_iter_t *it, size_t i) {
  if (!it->tab || i >= it->tab->cap) return NULL;
  zdir_elem_t *e = atomic_load_explicit(&it->tab->slot[i], memory_order_acquire);
  return e == ZDIR_TOMB ? NULL : e;
}

zdir_elem_t *const *zdir_tick_list(const view_snapshot_t *view, size_t *n) {
  const zdir_tick_t *t = (view && view->dir) ? atomic_load_explicit(&view->dir->tick, memory_order_acquire) : NULL;
  *n = t ? t->n : 0;
  return t ? t->e : NULL;
}

/* A zone's name, entry and flags in a directory-owned element.  The element takes over one reference of `entry` (unless `borrowed`).
 * order: the position of the zone in the listing of the view.  NULL: out of memory (the caller still owns the reference). */
static zdir_elem_t *zdir_elem_new_owned(zone_db_entry_t *entry, uint8_t kind, int64_t order) {
  size_t l = strlen(entry->domain);
  zdir_elem_t *e = calloc(1, sizeof(*e) + l + 1);
  if (!e) return NULL;
  memcpy(e->name, entry->domain, l + 1);
  e->klen = (uint8_t)zone_key_len(e->name);
  e->hash = zdir_name_hash(e->name);
  e->source_id = order;
  atomic_init(&e->state, ZDIR_ST_RESIDENT);
  e->kind = (uint8_t)(kind | ZDIR_K_OWNED);
  e->flags = 0;                         /* (whether the tick looks at it: its entry says, zdir_ticks()) */
  atomic_init(&e->entry, entry);
  return e;
}

bool view_set_entries(view_snapshot_t *view, zone_db_entry_t *const *entries, size_t n) {
  view_clear_dir(view);
  zdir_t *d = zdir_new();
  if (!d) return false;
  pthread_mutex_lock(&g_zone_db_rebuild_lock);
  bool ok = zdir_reserve(d, n);
  for (size_t i = 0; ok && i < n; i++) {
    if (!entries[i]) continue;
    zdir_elem_t *e = zdir_elem_new_owned(entries[i], ZDIR_K_BORROWED, (int64_t)i);
    if (!e) {
      ok = false;
      break;
    }
    zdir_elem_t *dup = zdir_insert(d, e);      /* (a name listed twice: the later entry wins) */
    if (dup) free(dup);                        /* (borrowed entry, nothing else to give back) */
  }
  pthread_mutex_unlock(&g_zone_db_rebuild_lock);
  if (ok) {
    zdir_tick_t *tk = NULL;
    ok = zdir_tick_make(d, true, NULL, 0, NULL, 0, &tk);
    atomic_store_explicit(&d->tick, tk, memory_order_release);
  }
  if (!ok) {
    zdir_unref(d);
    return false;
  }
  view->dir = d;
  return true;
}

void view_clear_dir(view_snapshot_t *view) {
  zdir_unref(view->dir);
  view->dir = NULL;
}

/* ---- D1a phase 2 (design 9): zones shared by in-view from the database of another view ----
 * The element of a name the view lists in its ivdb is the one the owner view's directory has for it, or none (the zone is not in the owner's database now, so the name
 * is no zone of this view at this moment; a lookup of a name below it goes on to the zones above).  The owner's element is returned as it is: the Backend asks for its
 * data in the owner's name (zdir_holder_view()), and an entry that is resident is the owner's entry, as for a zone shared by phase 1. */
static zdir_elem_t *zdir_ivdb_find(const view_snapshot_t *view, uint32_t hash, const char *key, size_t klen) {
  if (!view->ivdb_cap) return NULL;
  size_t i = hash & (view->ivdb_cap - 1);
  for (;;) {
    const zdir_ivdb_t *l = &view->ivdb[i];
    if (!l->name) return NULL;
    if (l->hash == hash && l->klen == klen && dns_ascii_ncase_eq(l->name, key, klen)) {
      const zdir_tab_t *st = zdir_tab_of(l->src);
      return st ? zdir_tab_find(st, hash, key, klen) : NULL;
    }
    i = (i + 1) & (view->ivdb_cap - 1);
  }
}

/* put name into a table made by ivdb_alloc(); false: out of memory */
bool view_ivdb_add(view_snapshot_t *view, const char *name, const view_snapshot_t *src) {
  size_t klen = zone_key_len(name);
  if (klen > 255) return false;
  char *copy = malloc(klen + 2);
  if (!copy) return false;
  memcpy(copy, name, klen);
  copy[klen] = '.';
  copy[klen + 1] = '\0';
  for (size_t i = 0; i < klen; i++) copy[i] = (char)tolower((unsigned char)copy[i]);
  uint32_t h = calc_fnv1a_strn(copy, klen);
  size_t i = h & (view->ivdb_cap - 1);
  while (view->ivdb[i].name) {
    if (view->ivdb[i].hash == h && view->ivdb[i].klen == klen && dns_ascii_ncase_eq(view->ivdb[i].name, copy, klen)) {     /* (a name written twice: the first stays) */
      free(copy);
      return true;
    }
    i = (i + 1) & (view->ivdb_cap - 1);
  }
  view->ivdb[i] = (zdir_ivdb_t){ copy, h, (uint8_t)klen, src };
  view->ivdb_n++;
  return true;
}

bool view_ivdb_alloc(view_snapshot_t *view, size_t names) {
  size_t cap = 8;
  while (cap < names * 2) cap <<= 1;
  view->ivdb = calloc(cap, sizeof(zdir_ivdb_t));
  if (!view->ivdb) return false;
  view->ivdb_cap = cap;
  view->ivdb_n = 0;
  return true;
}

void view_ivdb_free(view_snapshot_t *view) {
  for (size_t i = 0; i < view->ivdb_cap; i++) free(view->ivdb[i].name);
  free(view->ivdb);
  view->ivdb = NULL;
  view->ivdb_cap = view->ivdb_n = 0;
}

/* the name of the owner view of a name in the view's ivdb; NULL: it is not there */
static const char *zdir_ivdb_owner(const view_snapshot_t *view, const char *name) {
  if (!view->ivdb_cap) return NULL;
  size_t klen = zone_key_len(name);
  uint32_t h = calc_fnv1a_strn(name, klen);
  size_t i = h & (view->ivdb_cap - 1);
  for (;;) {
    const zdir_ivdb_t *l = &view->ivdb[i];
    if (!l->name) return NULL;
    if (l->hash == h && l->klen == klen && dns_ascii_ncase_eq(l->name, name, klen)) return l->src->name;
    i = (i + 1) & (view->ivdb_cap - 1);
  }
}

const char *zdir_holder_view(const view_snapshot_t *view, const zdir_elem_t *el) {
  if (!view->ivdb_n || !el) return view->name;
  const zdir_tab_t *t = zdir_tab_of(view);
  if (t && zdir_tab_find(t, el->hash, el->name, el->klen) == el) return view->name;      /* the view's own zone */
  if (!view->ivdb_cap) return view->name;
  size_t i = el->hash & (view->ivdb_cap - 1);
  for (;;) {
    const zdir_ivdb_t *l = &view->ivdb[i];
    if (!l->name) return view->name;
    if (l->hash == el->hash && l->klen == el->klen && dns_ascii_ncase_eq(l->name, el->name, el->klen)) return l->src->name ? l->src->name : view->name;
    i = (i + 1) & (view->ivdb_cap - 1);
  }
}

// view 内で apex が domain と一致するゾーンを返す (最長一致ではなく完全一致)。
zdir_elem_t *zdir_find_exact(const view_snapshot_t *view, const char *domain) {
  const zdir_tab_t *t = domain ? zdir_tab_of(view) : NULL;
  if (!domain || (!t && !(view && view->ivdb_n))) return NULL;
  size_t klen = zone_key_len(domain);
  uint32_t h = calc_fnv1a_strn(domain, klen);
  zdir_elem_t *hit = t ? zdir_tab_find(t, h, domain, klen) : NULL;
  return (hit || !view->ivdb_n) ? hit : zdir_ivdb_find(view, h, domain, klen);
}

zone_db_entry_t *find_zone_exact_in_view(view_snapshot_t *view, const char *domain) {
  zref_t z;
  return zref_find_exact(view, domain, &z) ? z.entry : NULL;
}


view_snapshot_t *snapshot_find_view(zone_db_snapshot_t *snap, const char *view_name) {
  if (!snap || !snap->views || !view_name) return NULL;
  for (size_t v = 0; v < snap->view_count; v++) {
    if (snap->views[v].name && strcasecmp(snap->views[v].name, view_name) == 0) {
      return &snap->views[v];
    }
  }
  return NULL;
}

// 同じゾーン名が複数の view にあり得るので、ゾーン単位の処理は必ず view を指定して引く (R-26)。
zone_db_entry_t *snapshot_get_zone_in_view(zone_db_snapshot_t *snap, const char *view_name,
                                           const char *domain) {
  return find_zone_exact_in_view(snapshot_find_view(snap, view_name), domain);
}

static bool entry_is_replica(const zone_db_entry_t *e) { return e && e->source == ZONE_SRC_REPLICA; }

zdir_elem_t *zdir_find_own(const view_snapshot_t *view, const char *domain) {
  zdir_elem_t *el = view ? zdir_lookup(view->dir, domain) : NULL;
  return el && view_owns_elem(el) ? el : NULL;
}

/* the member of a catalog zone, or the zone of a feed, with this name that the view itself holds (not one that it shares by in-view), or NULL */
static zone_db_entry_t *view_own_member(const view_snapshot_t *view, const char *domain) {
  const zdir_elem_t *el = zdir_find_own(view, domain);
  zone_db_entry_t *e = el ? zdir_entry(el) : NULL;
  return e && (e->is_catalog_member || entry_is_replica(e)) ? e : NULL;
}

// domainに一致するゾーンを、view_nameが指定されていればそのview内だけを、
// NULLなら全view横断で検索する。戻り値は一致したview数(0/1/2以上)。
// 1件のみ一致した場合にresultへ結果を格納する。
// A member of a catalog zone, or a zone of a feed, has no zone { }: it counts as a zone of its view, with result->zcfg NULL.
int lookup_zone_across_views(zone_db_snapshot_t *snap, server_config_t *cfg,
                             const char *domain, const char *view_name,
                             zone_lookup_result_t *result) {
  if (!cfg || !domain || !result) return 0;
  int matches = 0;
  for (view_config_t *v = cfg->views; v; v = v->next) {
    if (view_name && v->name && strcasecmp(v->name, view_name) != 0) continue;
    zone_config_t *zcfg = view_find_zone_config(v, domain);
    const char *ename = v->name;
    if (!zcfg && view_name) {
      /* a view that was named and shares the zone with an earlier one (zone { in-view }): the command is for the zone of the owner view.
       * Without a view name the owner view alone counts, so a shared zone is one match. */
      zone_config_t *stub = view_find_in_view(v, domain);
      if (stub) {
        zcfg = stub->ext->iv->target;
        ename = stub->ext->iv->view;
      }
    }
    zone_db_entry_t *entry = !ename ? NULL : zcfg ? snapshot_get_zone_in_view(snap, ename, domain) : view_own_member(snapshot_find_view(snap, ename), domain);
    if (!zcfg && !entry) continue;
    matches++;
    if (matches == 1) {
      result->entry = entry;
      result->zcfg = zcfg;
      result->view_name = ename;
    }
  }
  return matches;
}

// 全 view を横断して最初に一致したゾーンを返す。どの view のエントリかを区別できないため、
// サーバーのコードでは使わないこと (単体テスト用)。view ごとの処理は snapshot_get_zone_in_view()。
zone_db_entry_t *snapshot_get_zone(zone_db_snapshot_t *snap, const char *domain) {
  if (!snap || !domain || !snap->views) return NULL;
  for (size_t v = 0; v < snap->view_count; v++) {
    zone_db_entry_t *e = find_zone_exact_in_view(&snap->views[v], domain);
    if (e) return e;
  }
  return NULL;
}
/* The zone that holds qname: the longest suffix of the name that is a zone of the view (the root zone last).  O-08: the label
 * boundary is an unescaped '.' only ("a\.example.test" is not under "example.test").  Names are canonical (dns_wire.h), so the
 * comparison with a zone name ignores the case. */
zdir_elem_t *zdir_find_suffix(const view_snapshot_t *view, const char *qname) {
  const zdir_tab_t *t = qname ? zdir_tab_of(view) : NULL;
  if (!t && !(qname && view && view->ivdb_n)) return NULL;
  const bool iv = view->ivdb_n != 0;           /* some zones of the view are shared from the database of another view (D1a phase 2) */
  size_t q_len = zone_key_len(qname);
  const char *cursor = qname;
  size_t remaining = q_len;
  while (remaining > 0) {
    uint32_t h = calc_fnv1a_strn(cursor, remaining);
    zdir_elem_t *hit = t ? zdir_tab_find(t, h, cursor, remaining) : NULL;
    if (!hit && iv) hit = zdir_ivdb_find(view, h, cursor, remaining);
    if (hit) return hit;
    // 次のラベル境界まで進める (末尾のルートの '.' は remaining の外)
    const char *dot = strchr_unescaped(cursor, '.');
    if (!dot || (size_t)(dot - cursor) >= remaining) break;
    remaining -= (size_t)(dot - cursor) + 1;
    cursor = dot + 1;
  }
  // ルートゾーン（"." または空文字列）へのフォールバック
  zdir_elem_t *root = t ? zdir_tab_find(t, calc_fnv1a_strn("", 0), "", 0) : NULL;
  return (root || !iv) ? root : zdir_ivdb_find(view, calc_fnv1a_strn("", 0), "", 0);
}

/* ------------------------------------------------------------------------------------------------------------- */
/* 0.7 store S3: the lookup that asks the heap directory and the store (design 2.2)                              */
/* ------------------------------------------------------------------------------------------------------------- */

_Atomic(const dbdir_ops_t *) g_dbdir = ATOMIC_VAR_INIT(NULL);

zone_ext_shared_t *zref_settings(const zref_t *z, bool *known) {
  if (z->el) return zdir_settings(z->el, known);
  const dbdir_ops_t *ops = dbdir();
  zone_ext_shared_t *const sh = ops && z->settings ? ops->settings(z->settings) : NULL;
  if (known) *known = sh != NULL || (z->settings == 0 && z->zstate == ZREF_ST_ABSENT);      /* (a stored body came with its settings, or with none; a record without a body has only been named) */
  return sh;
}

/* A walk of the attach table (a read section is open).  A table that grows while it is walked is another table: the position means nothing in it, and elements are skipped (or seen twice).  The walk that
 * sees the table change starts again (reset() lets the caller drop what the first part collected), a few times; fn returns false to stop the walk (no memory), which ends it with false.  true: the walk saw
 * one table from the beginning to the end (or the table grew again and again: what was seen last stands). */
#ifdef KARIDNS_UNIT_TEST
void (*g_attach_walk_between)(void);            /* tests: called after each element, to grow the table in the middle of a walk */
#endif
bool attach_walk(bool (*fn)(zdir_elem_t *el, void *ud), void (*reset)(void *ud), void *ud) {
  const dbdir_ops_t *ops = dbdir();
  if (!ops) return true;
  for (int round = 0;; round++) {
    const uint64_t tid = ops->attach_tab_id();
    size_t pos = 0;
    for (zdir_elem_t *el; (el = ops->attach_next(&pos)) != NULL;) {
      if (!fn(el, ud)) return false;
#ifdef KARIDNS_UNIT_TEST
      if (g_attach_walk_between) g_attach_walk_between();
#endif
    }
    if (ops->attach_tab_id() == tid || round >= 3) return true;
    if (reset) reset(ud);
  }
}

/* the id of the view in the store; the answer is kept in the view of the snapshot (see view_snapshot_t.sid_state) */
int zref_view_sid(const view_snapshot_t *view) {
  const dbdir_ops_t *ops = dbdir();
  if (!ops || !view || !view->name || view->db_none) return -1;
  _Atomic uint32_t *sp = (_Atomic uint32_t *)&view->sid_state;
  uint32_t st = atomic_load_explicit(sp, memory_order_relaxed);
  if (st != 0 && (st & 0xFFFFu) != 0xFFFFu) return (int)(st & 0xFFFFu) - 1;
  uint32_t gen = ops->view_gen() & 0xFFFFu;
  if (st != 0 && (st >> 16) == gen) return -1;
  int sid = ops->view_sid(view->name);
  atomic_store_explicit(sp, sid >= 0 ? (uint32_t)(sid + 1) : (0xFFFFu | (gen << 16)), memory_order_relaxed);
  return sid;
}

/* the owner view of a name that the view shares by in-view from the database of another view (NULL: the view lists no such name) */
static const view_snapshot_t *zdir_ivdb_src(const view_snapshot_t *view, uint32_t hash, const char *key, size_t klen) {
  if (!view->ivdb_cap) return NULL;
  size_t i = hash & (view->ivdb_cap - 1);
  for (;;) {
    const zdir_ivdb_t *l = &view->ivdb[i];
    if (!l->name) return NULL;
    if (l->hash == hash && l->klen == klen && dns_ascii_ncase_eq(l->name, key, klen)) return l->src;
    i = (i + 1) & (view->ivdb_cap - 1);
  }
}

static void zref_from_elem(zref_t *out, zdir_elem_t *el, const char *hview) {
  out->el = el;
  out->entry = zdir_entry(el);
  out->hview = hview;
  if (__builtin_expect(!out->entry, 0)) out->refused = atomic_load_explicit(&el->state, memory_order_acquire) == ZDIR_ST_REFUSED;      /* (no entry a moment ago: a version that comes now is what the next lookup finds) */
  if (el->kind & ZDIR_K_STORED) {
    out->zid = el->zid;
    out->sview = (int16_t)el->sview;
  }
}

/* the number of labels of name[0..len) (escapes respected): what the store's depth counts keep (store_name_labels()) */
static unsigned zref_labels(const char *name, size_t len) {
  if (len == 0) return 0;
  unsigned c = 1;
  for (size_t i = 0; i < len; i++) {
    if (name[i] == '\\' && i + 1 < len) i++;
    else if (name[i] == '.') c++;
  }
  return c;
}

/* 0.8, without the store: how many zones are refused and have no version to answer with (all views): the lookup probes for them only when there are any */
static _Atomic size_t g_refused_n;
size_t dbreg_refused_count(void) { return atomic_load_explicit(&g_refused_n, memory_order_relaxed); }
/* the refused zone of that name (the key without the trailing dot), NULL: none */
static zdir_elem_t *zref_refused_elem(const view_snapshot_t *vs, const char *key, size_t klen, unsigned labels) {
  const zdir_t *const d = vs->db_none ? NULL : atomic_load_explicit(&vs->refd, memory_order_acquire);
  const zdir_tab_t *const t = d ? atomic_load_explicit(&d->tab, memory_order_acquire) : NULL;
  return t && labels <= atomic_load_explicit(&t->dmax, memory_order_acquire) ? zdir_tab_find(t, calc_fnv1a_strn(key, klen), key, klen) : NULL;
}
static bool zref_probe_refused(const view_snapshot_t *vs, const char *key, size_t klen, unsigned labels, zref_t *out) {
  zdir_elem_t *const e = zref_refused_elem(vs, key, klen, labels);
  if (!e) return false;
  zref_clear(out);
  zref_from_elem(out, e, vs->name);
  return true;
}

/* One probe of `view`'s own zones (the heap directory, then the store) and of `owner`'s when the view shares the name by in-view.  The folded name and the depth
 * information are of the store lookup only. */
typedef struct {
  const dbdir_ops_t *ops;
  char fn[DNS_NAME_TEXT_SIZE];   /* the folded name (lower case): as long as a presentation name can be */
  size_t fn_len;                 /* what was folded */
  bool fold_done;
} zref_walk_t;

static bool zref_probe_sid(int sid, zref_walk_t *w, const char *qname, const char *cursor, size_t remaining, unsigned labels, zref_t *out);
static bool zref_probe_store(const view_snapshot_t *vs, zref_walk_t *w, const char *qname, const char *cursor, size_t remaining, unsigned labels, zref_t *out) {
  if (!w->ops) return zref_probe_refused(vs, cursor, remaining, labels, out);
  int sid = zref_view_sid(vs);
  if (sid < 0 || !zref_probe_sid(sid, w, qname, cursor, remaining, labels, out)) return false;
  out->hview = vs->name;
  return true;
}
static bool zref_probe_sid(int sid, zref_walk_t *w, const char *qname, const char *cursor, size_t remaining, unsigned labels, zref_t *out) {
  const dbdir_ops_t *ops = w->ops;
  unsigned dmax = ops->depth_max(sid);
  if (dmax < 63 && labels > dmax) return false;                                            /* the depth skip: no stored zone is that deep (the root zone has 0 labels) */
  if (ops->depth_min && labels < ops->depth_min(sid)) return false;                      /* 0.7: the other depth skip: no stored zone is that shallow (a zone file's "test" above a store of zN.test probes nothing; the no-fault lookup looks at one page of ix less a suffix) */
  if (remaining > STORE_NAME_MAX) return false;                                              /* (the store keeps no name this long: it asks nothing, and the folded copy is never read past what was written) */
  if (!w->fold_done && remaining > 0) {                                                     /* (the folded name is made once, on the first suffix that has to ask the store) */
    size_t n = zone_key_len(qname);
    if (n > sizeof(w->fn) - 1) n = sizeof(w->fn) - 1;
    for (size_t i = 0; i < n; i++) {                                                        /* (ASCII folding, as the store keeps the names: no locale lookup per octet) */
      const unsigned char c = (unsigned char)qname[i];
      w->fn[i] = (char)(c >= 'A' && c <= 'Z' ? c | 0x20 : c);
    }
    w->fn[n] = 0;
    w->fn_len = n;
    w->fold_done = true;
  }
  if (remaining && (size_t)(cursor - qname) + remaining > w->fn_len) return false;          /* (never read past what was folded) */
  const char *f = remaining ? w->fn + (cursor - qname) : "";
  zref_clear(out);
  if (!ops->find(sid, f, remaining, out)) return false;
  out->sview = (int16_t)sid;
  if (out->busy && out->name[0] == '\0') {                                                 /* (the zone the cell would have been: the canonical name for the park) */
    memcpy(out->name, f, remaining);
    out->name[remaining] = '.';
    out->name[remaining + 1] = '\0';
  }
  return true;
}

bool zref_find_suffix(const view_snapshot_t *view, const char *qname, zref_t *out) {
  zref_clear(out);
  if (!view || !qname) return false;
  const zdir_tab_t *t = zdir_tab_of(view);
  const dbdir_ops_t *ops = dbdir();
  const bool iv = view->ivdb_n != 0;
  const bool db = ops || __builtin_expect(dbreg_refused_count() != 0, 0);      /* (what is asked after the heap directory: the store, or the names of the refused zones) */
  if (!t && !iv && !db) return false;
  zref_walk_t w;                 /* (not zero-filled: fn[] is 1 KiB and is read only up to fn_len after fold_done; the memset was 2 % of a worker, 0.7 form A profile) */
  w.ops = ops;
  w.fn_len = 0;
  w.fold_done = false;
  size_t q_len = zone_key_len(qname);
  unsigned labels = zref_labels(qname, q_len);
  const unsigned tdmax = t ? atomic_load_explicit(&t->dmax, memory_order_acquire) : 0;
  const char *cursor = qname;
  size_t remaining = q_len;
  while (remaining > 0) {
    const bool heap = t && labels <= tdmax;                  /* (0.7: a suffix deeper than every name of the table is not probed: zdir_tab.dmax) */
    const uint32_t h = heap || iv ? calc_fnv1a_strn(cursor, remaining) : 0;
    zdir_elem_t *hit = heap ? zdir_tab_find(t, h, cursor, remaining) : NULL;
    if (hit) {
      zref_from_elem(out, hit, view->name);
      if (__builtin_expect(!out->entry && db && !ops, 0)) out->refused = out->refused || zref_refused_elem(view, cursor, remaining, labels);      /* (it is in the index still, and is being read again: refused until that is over) */
      return true;
    }
    /* a name the view shares by in-view from another view's database hides a zone of that name in the view's own database, as a zone { } block does (D-PRIO): the stub is asked
     * before the view's own store, and when the owner has no such zone the name is nobody's here */
    const view_snapshot_t *src = iv ? zdir_ivdb_src(view, h, cursor, remaining) : NULL;
    if (src) {
      const zdir_tab_t *st = zdir_tab_of(src);
      hit = st ? zdir_tab_find(st, h, cursor, remaining) : NULL;
      if (hit) {
        zref_from_elem(out, hit, src->name ? src->name : view->name);
        if (__builtin_expect(!out->entry && db && !ops, 0)) out->refused = out->refused || zref_refused_elem(src, cursor, remaining, labels);
        return true;
      }
      if (db && zref_probe_store(src, &w, qname, cursor, remaining, labels, out)) return true;
    } else if (db && zref_probe_store(view, &w, qname, cursor, remaining, labels, out)) {
      return true;
    }
    const char *dot = strchr_unescaped(cursor, '.');
    if (!dot || (size_t)(dot - cursor) >= remaining) break;
    remaining -= (size_t)(dot - cursor) + 1;
    cursor = dot + 1;
    labels--;
  }
  /* the root zone (".") */
  {
    uint32_t h = calc_fnv1a_strn("", 0);
    zdir_elem_t *root = t ? zdir_tab_find(t, h, "", 0) : NULL;
    if (root) {
      zref_from_elem(out, root, view->name);
      return true;
    }
    const view_snapshot_t *rsrc = iv ? zdir_ivdb_src(view, h, "", 0) : NULL;
    if (rsrc) {
      const zdir_tab_t *st = zdir_tab_of(rsrc);
      root = st ? zdir_tab_find(st, h, "", 0) : NULL;
      if (root) {
        zref_from_elem(out, root, rsrc->name ? rsrc->name : view->name);
        return true;
      }
      if (db && zref_probe_store(rsrc, &w, qname, "", 0, 0, out)) return true;
    } else if (db && zref_probe_store(view, &w, qname, "", 0, 0, out)) {
      return true;
    }
  }
  return false;
}

/* 0.7: the walk of a cold name on a store thread (dns_db_store.c cold_job()): the store's probes that zref_find_suffix() makes for `qname` in the view whose id in the store is sid, from the longest
 * suffix down (the same folding and depth skip), until one names a zone.  The thread may wait for the disk: that is the point, the pages of the name index and the cells that a worker's lookup of the
 * name reads come into memory.  The heap directory and the in-view sources are not looked at (they are in memory).  true: a suffix named a zone of the store. */
bool zref_store_walk(int sid, const char *qname, zref_t *out) {
  const dbdir_ops_t *ops = dbdir();
  if (!ops || sid < 0 || !qname) return false;
  zref_walk_t w;                 /* (not zero-filled: fn[] is 1 KiB and is read only up to fn_len after fold_done; the memset was 2 % of a worker, 0.7 form A profile) */
  w.ops = ops;
  w.fn_len = 0;
  w.fold_done = false;
  const size_t q_len = zone_key_len(qname);
  unsigned labels = zref_labels(qname, q_len);
  const char *cursor = qname;
  size_t remaining = q_len;
  zref_t own, *zp = out ? out : &own;
  zref_clear(zp);
  while (remaining > 0) {
    if (zref_probe_sid(sid, &w, qname, cursor, remaining, labels, zp)) return !zp->busy && !zp->cold;
    const char *dot = strchr_unescaped(cursor, '.');
    if (!dot || (size_t)(dot - cursor) >= remaining) break;
    remaining -= (size_t)(dot - cursor) + 1;
    cursor = dot + 1;
    labels--;
  }
  return zref_probe_sid(sid, &w, qname, "", 0, 0, zp) && !zp->busy && !zp->cold;
}

bool zref_find_exact(const view_snapshot_t *view, const char *domain, zref_t *out) {
  zref_clear(out);
  if (!view || !domain) return false;
  const zdir_tab_t *t = zdir_tab_of(view);
  const dbdir_ops_t *ops = dbdir();
  if (!t && !view->ivdb_n && !ops) return false;
  size_t klen = zone_key_len(domain);
  uint32_t h = calc_fnv1a_strn(domain, klen);
  zdir_elem_t *hit = t ? zdir_tab_find(t, h, domain, klen) : NULL;
  if (hit) {
    zref_from_elem(out, hit, view->name);
    return true;
  }
  zref_walk_t w;                 /* (not zero-filled: fn[] is 1 KiB and is read only up to fn_len after fold_done; the memset was 2 % of a worker, 0.7 form A profile) */
  w.ops = ops;
  w.fn_len = 0;
  w.fold_done = false;
  const view_snapshot_t *src = view->ivdb_n ? zdir_ivdb_src(view, h, domain, klen) : NULL;       /* (an in-view name hides a zone of the view's own database: D-PRIO) */
  if (src) {
    const zdir_tab_t *st = zdir_tab_of(src);
    hit = st ? zdir_tab_find(st, h, domain, klen) : NULL;
    if (hit) {
      zref_from_elem(out, hit, src->name ? src->name : view->name);
      return true;
    }
    return ops && zref_probe_store(src, &w, domain, domain, klen, zref_labels(domain, klen), out);
  }
  return ops && zref_probe_store(view, &w, domain, domain, klen, zref_labels(domain, klen), out);
}

bool zref_find_refused(const view_snapshot_t *view, const char *domain, zref_t *out) {
  if (!view || !domain || dbdir() || dbreg_refused_count() == 0) return false;
  const size_t klen = zone_key_len(domain);
  const uint32_t h = calc_fnv1a_strn(domain, klen);
  const view_snapshot_t *const src = view->ivdb_n ? zdir_ivdb_src(view, h, domain, klen) : NULL;
  return zref_probe_refused(src ? src : view, domain, klen, zref_labels(domain, klen), out);
}

zone_db_entry_t *find_zone_in_view(view_snapshot_t *view, const char *qname) {
  zref_t z;
  return zref_find_suffix(view, qname, &z) ? z.entry : NULL;
}

/* Does the zone hold a DELEG RRset at qname, in the version that a request judged by cfg gets?  (Not for a zone that is not in memory.) */
static bool parent_has_deleg(const zone_db_entry_t *p, const server_config_t *cfg, const char *qname) {
  const zone_version_t *v = zone_version_for(p, cfg);
  const zone_image_t *img = v ? v->image : NULL;
  if (!img || !(img->flags & ZONE_IMAGE_F_DELEG)) return false;
  const uint32_t id = zone_image_find_name(img, qname);
  return id != ZONE_IMAGE_NONE && zone_image_rrset_next(img, id, DNS_TYPE_DELEG, zone_image_name_first_rr(img, id)) != ZONE_IMAGE_NONE;
}

/* R-32: RFC 4035 §3.1.4.1 / §3.1.5: DS は委任点の親側にしか無い権威データで、子ゾーンは DS を持たない。
 * QTYPE DS の QNAME が見つかったゾーンの頂点そのものなら、親の名前 (最初のラベルを除いた名前、1 ラベルなら
 * ルート) で探し直し、あればそのゾーンから答える (DS、または親の SOA と NSEC/NSEC3 による NODATA。親がさらに
 * 上で委任していれば参照応答)。親を持たないとき、または親が forward ゾーン (権威データを持たない) のときは
 * 子の頂点から権威のある NODATA を返す (§3.1.4.1 がこの場合に定める応答)。QUERY 以外は qtype に 0 を渡す。
 * QTYPE DELEG of a client without DE (with it the callers pass 43, dns_route_type()): the zone above answers when it delegates the name with DELEG (draft-ietf-deleg-13 §5.2.2.2: its rules
 * apply also to a server that serves both the parent and the child zone), else the child does, as for any type it does not know. */
zone_db_entry_t *find_zone_for_query_zref(view_snapshot_t *view, const server_config_t *cfg, const char *qname, uint16_t qtype, zref_t *out) {
  zref_t own;
  zref_t *z = out ? out : &own;
  (void)zref_find_suffix(view, qname, z);
  zone_db_entry_t *entry = z->entry;
  const char *zn = entry ? entry->domain : zref_present(z) && !z->busy ? zref_name(z) : NULL;      /* (a child whose data is not here is no reason to wait: the answer is the parent's) */
  if (z->cold || (qtype != 43 && qtype != DNS_TYPE_DELEG) || !zn || !domain_names_match_ci(zn, qname)) return entry;
  size_t q_len = zone_key_len(qname);
  if (q_len == 0) return entry; // ルート自身の DS は親を持たない
  const char *dot = strchr_unescaped(qname, '.');
  const char *parent = (dot && (size_t)(dot - qname) < q_len) ? dot + 1 : ".";
  zref_t par;
  (void)zref_find_suffix(view, parent, &par);
  zone_db_entry_t *p = par.entry;
  /* 0.8: a parent that has no data and gets none by waiting (a refused zone of the database, a zone file that could not be loaded) says nothing of the child: that answers, as with BIND 9.20.32 (measured: NOERROR, its SOA) */
  if (par.refused) return entry;
  if (par.cold || (zref_present(&par) && !p)) {          /* (0.7: a parent the no-fault lookup could not tell without the disk is not "no parent": the worker hands the name to a store thread) */        /* the parent is in the directory and not in memory (or the store could not say now): the answer comes from it, so it is the zone to wait for */
    *z = par;
    return NULL;
  }
  if (!p || p == entry || p->kind == ZONE_KIND_FORWARD) return entry;
  if (p->kind == ZONE_KIND_PRIMARY && !p->is_secondary) {
    const zone_version_t *const pv = zone_version_for(p, cfg);
    if (!pv || !pv->image || pv->image->n_rrs == 0) return entry;
  }
  if (qtype == DNS_TYPE_DELEG && !parent_has_deleg(p, cfg, qname)) return entry;
  *z = par;
  return p;
}

/* the heap element of the lookup, for the callers that know the directory only (an attached store zone's registry element is returned too; a store zone that is not in memory has none) */
zone_db_entry_t *find_zone_for_query_ex(view_snapshot_t *view, const char *qname, uint16_t qtype, zdir_elem_t **elem_out) {
  zref_t z;
  zone_db_entry_t *e = find_zone_for_query_zref(view, NULL, qname, qtype, &z);
  if (elem_out) *elem_out = z.el;
  return e;
}

zone_db_entry_t *find_zone_for_query(view_snapshot_t *view, const char *qname, uint16_t qtype) {
  return find_zone_for_query_ex(view, qname, qtype, NULL);
}
/* ---- the names of the views (0.7 store S5): the entry points at one interned copy ---- */
static struct {
  pthread_mutex_t lock;
  char **name;
  size_t n, cap;
} g_vname = { PTHREAD_MUTEX_INITIALIZER, NULL, 0, 0 };

const char *zone_view_name(const char *name) {
  if (!name) name = "";
  const char *r = "";
  pthread_mutex_lock(&g_vname.lock);
  for (size_t i = 0; i < g_vname.n; i++) {
    if (strcmp(g_vname.name[i], name) == 0) {
      r = g_vname.name[i];
      goto out;
    }
  }
  if (g_vname.n == g_vname.cap) {
    size_t ncap = g_vname.cap ? g_vname.cap * 2 : 16;
    char **nn = realloc(g_vname.name, ncap * sizeof(*nn));
    if (!nn) goto out;                       /* (no memory: the entry has no view name, it is the default view's) */
    g_vname.name = nn;
    g_vname.cap = ncap;
  }
  char *copy = strdup(name);
  if (!copy) goto out;
  g_vname.name[g_vname.n++] = copy;
  r = copy;
out:
  pthread_mutex_unlock(&g_vname.lock);
  return r;
}

/* ---- the entry pool (0.7 store S5, design 4.2) ----
 * The entry of a zone that is attached from the store is a slot of ENTRY_SLOT octets (the core of zone_db_entry_t and the zone's name behind it) in a slab of ENTRY_SLAB octets: no allocator call
 * per attach, no header, and the slots of a slab lie together, so memory that a detach gives back is a slab that can go whole.  The first slot of a slab is its header; the slab is aligned to its
 * size, so the slab of a slot is found by masking the address.  A slab that has no slot in use is freed when other slabs hold at least one slab of free slots (one spare is kept).  One mutex: the
 * pool is used at the rate of attaches and detaches (30k a second at most), by the store threads and the thread that frees the entries. */
/* Under AddressSanitizer a freed slot is poisoned, so that a use after free of an entry is found as it is for a malloc block (the pool would otherwise hand the memory back to the next entry without a word). */
#if defined(__SANITIZE_ADDRESS__)
#define EPOOL_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define EPOOL_ASAN 1
#endif
#endif
#ifdef EPOOL_ASAN
#include <sanitizer/asan_interface.h>
#define EPOOL_POISON(p) ASAN_POISON_MEMORY_REGION((p), 256u)
#define EPOOL_UNPOISON(p) ASAN_UNPOISON_MEMORY_REGION((p), 256u)
#else
#define EPOOL_POISON(p) ((void)(p))
#define EPOOL_UNPOISON(p) ((void)(p))
#endif
#define ENTRY_SLOT 256u
#define ENTRY_SLAB (2u << 20)
typedef struct epool_slab {
  struct epool_slab *next, *prev;     /* the slabs that have a slot to give (a free one, or one that was never used) */
  void *free;                         /* the freed slots, linked through their first word */
  uint32_t used;                      /* the slots in use */
  uint32_t bump;                      /* the slots 1..bump have been handed out at least once */
  bool listed;
} epool_slab_t;
#define EPOOL_SLOTS (ENTRY_SLAB / ENTRY_SLOT - 1u)
static struct {
  pthread_mutex_t lock;
  epool_slab_t *partial;
  uint64_t slabs, used, free_slots;   /* free_slots: the slots of every slab that are not in use */
  uint64_t allocs, frees, slab_new, slab_gone, fallback;
} g_epool = { .lock = PTHREAD_MUTEX_INITIALIZER };

static void epool_list_add(epool_slab_t *s) {
  s->prev = NULL;
  s->next = g_epool.partial;
  if (s->next) s->next->prev = s;
  g_epool.partial = s;
  s->listed = true;
}
static void epool_list_del(epool_slab_t *s) {
  if (s->prev) s->prev->next = s->next;
  else g_epool.partial = s->next;
  if (s->next) s->next->prev = s->prev;
  s->next = s->prev = NULL;
  s->listed = false;
}

static void *epool_alloc(void) {
  pthread_mutex_lock(&g_epool.lock);
  epool_slab_t *s = g_epool.partial;
  if (!s) {
    void *mem = aligned_alloc(ENTRY_SLAB, ENTRY_SLAB);
    if (!mem) {
      g_epool.fallback++;
      pthread_mutex_unlock(&g_epool.lock);
      return NULL;
    }
    s = mem;
    memset(s, 0, sizeof(*s));
    epool_list_add(s);
    g_epool.slabs++;
    g_epool.slab_new++;
    g_epool.free_slots += EPOOL_SLOTS;
  }
  uint8_t *p;
  if (s->free) {
    p = s->free;
    EPOOL_UNPOISON(p);
    s->free = *(void **)(void *)p;
  } else {
    p = (uint8_t *)s + (size_t)(++s->bump) * ENTRY_SLOT;
  }
  s->used++;
  g_epool.used++;
  g_epool.free_slots--;
  g_epool.allocs++;
  if (!s->free && s->bump == EPOOL_SLOTS) epool_list_del(s);       /* (full) */
  pthread_mutex_unlock(&g_epool.lock);
  memset(p, 0, ENTRY_SLOT);
  return p;
}

static void epool_free(void *p) {
  epool_slab_t *s = (epool_slab_t *)((uintptr_t)p & ~(uintptr_t)(ENTRY_SLAB - 1u));
  pthread_mutex_lock(&g_epool.lock);
  *(void **)p = s->free;
  s->free = p;
  EPOOL_POISON(p);
  s->used--;
  g_epool.used--;
  g_epool.free_slots++;
  g_epool.frees++;
  if (!s->listed) epool_list_add(s);
  if (s->used == 0 && g_epool.free_slots - EPOOL_SLOTS >= EPOOL_SLOTS) {      /* (empty, and the others hold a slab's worth of free slots: this one goes) */
    epool_list_del(s);
    g_epool.slabs--;
    g_epool.slab_gone++;
    g_epool.free_slots -= EPOOL_SLOTS;
    pthread_mutex_unlock(&g_epool.lock);
    free(s);
    return;
  }
  pthread_mutex_unlock(&g_epool.lock);
}

void zone_entry_pool_stats(zone_entry_pool_stats_t *o) {
  pthread_mutex_lock(&g_epool.lock);
  o->slot_bytes = ENTRY_SLOT;
  o->slab_bytes = ENTRY_SLAB;
  o->slabs = g_epool.slabs;
  o->used = g_epool.used;
  o->free_slots = g_epool.free_slots;
  o->allocs = g_epool.allocs;
  o->frees = g_epool.frees;
  o->slab_new = g_epool.slab_new;
  o->slab_gone = g_epool.slab_gone;
  o->fallback = g_epool.fallback;
  pthread_mutex_unlock(&g_epool.lock);
}

/* The name of the zone is the FQDN with the trailing dot, at most 255 octets (a longer one is cut, as it always was); it is kept behind the struct in the
 * same block (0.7 B2: 256 octets in every entry were most of the entry for the zones of a database). */
#define ZONE_DOMAIN_MAX 255
static zone_db_entry_t *zone_entry_make(const char *domain, const char *view_name, bool light) {
  size_t dlen = domain ? strlen(domain) : 0;
  const bool add_dot = dlen > 0 && dns_name_len_no_root(domain, dlen) == dlen && dlen + 1 <= ZONE_DOMAIN_MAX;
  const size_t nlen = add_dot ? dlen + 1 : (dlen < ZONE_DOMAIN_MAX ? dlen : ZONE_DOMAIN_MAX);
  const size_t asked = sizeof(zone_db_entry_t) + nlen + 1;
  zone_db_entry_t *z = NULL;
  if (light && asked <= ENTRY_SLOT) z = epool_alloc();
  if (z) {
    z->pooled = 1;
    z->block_bytes = ENTRY_SLOT;
  } else {
    z = calloc(1, asked);
    if (!z) return NULL;
    z->block_bytes = (uint32_t)dns_alloc_size(z, asked);      /* (what memory-limit counts for the entry: zone_entry_fixed_now()) */
  }
  z->light = light;
  atomic_init(&z->active_axfr, 0);
  atomic_init(&z->snapshot_refs, 1);
  z->id = zone_entry_next_id();

  char *name = (char *)(z + 1);
  if (dlen > 0) memcpy(name, domain, add_dot ? dlen : nlen);
  if (add_dot) name[dlen] = '.';
  name[nlen] = '\0';
  z->domain = name;
  z->view_name = zone_view_name(view_name);
  /* The writer lock of a light entry is not made here: on FreeBSD's libthr a zeroed mutex is a valid, unlocked one whose ~112 octet block is allocated by its first use (as the IXFR history's lock below), so
   * a zone that is attached, served and taken out again never pays for it.  A zeroed lock is not a lock everywhere (macOS: the initializer is a signature), but the server core is FreeBSD-only. */
  if (!light) {
    pthread_mutex_init(&z->writer_lock, NULL);
    if (!zone_x_need(z)) {                                   /* (the extension is there from the start for every zone that is not a light attach) */
      if (z->pooled) epool_free(z);
      else free(z);
      return NULL;
    }
  }
  /* ixfr_history.lock is not initialized here: it relies on FreeBSD's libthr, where PTHREAD_MUTEX_INITIALIZER is NULL and the lock is made when it is first taken, so a
   * zone whose IXFR history is never touched (a database zone that is served and not changed) does not pay ~110 octets for it (ixfr_history_init_depth()).  A zeroed
   * lock is not a lock everywhere (macOS: the initializer is a signature), but the server core is FreeBSD-only (Linux and macOS build dag only), so nothing else runs this. */
  atomic_init(&z->rcu.active, &zone_version_empty);
  return z;
}

zone_db_entry_t *create_new_zone_entry(const char *domain, const char *view_name) { return zone_entry_make(domain, view_name, false); }
/* 0.7 store S5: the entry of a primary database zone of the store: the core alone, in a slot of the pool (when the name fits); the extension is made when something needs it */
zone_db_entry_t *create_light_zone_entry(const char *domain, const char *view_name) { return zone_entry_make(domain, view_name, true); }

static void zone_bytes_retired_add(int cls, int64_t delta);
static void zone_prev_release_on_free(zone_db_entry_t *entry);
/* D1a step 5: bytes of zones that were evicted and whose entries are not freed yet (they are in the retired total until then) */
static _Atomic int64_t g_evict_inflight;

rx_config_t *rx_config_new(zone_config_t *c) {
  rx_config_t *const r = c ? realloc(c, sizeof(*r)) : NULL;
  if (c && !r) free_zone_config(c);
  if (!r) return NULL;
  r->gen = 0;
  r->before = NULL;
  r->none = false;
  return r;
}
static void rx_config_free(rx_config_t *r) {
  if (r) free_zone_config(&r->c);
}

/* what an entry owns outside its block (the extension and what it points to) */
static void zone_x_release(zone_x_t *x) {
  if (x->groups) {
    for (int i = 0; i < x->group_count; i++) free(x->groups[i]);
    free(x->groups);
  }
  rx_config_free(rx_slot_get(&x->rxcfg));      /* B8t-2 */
  zone_ext_shared_unref(x->rx_sh);
  /* the member ids of a catalog zone belong to its entry (a rebuild only copies the pointers while it runs) */
  if (x->catalog_members) free_catalog_member_ids(x->catalog_members, x->catalog_member_count);
  free(x->catalog_master);
  free(x->catalog_member_unique_id);
  free(x->owning_catalog_domain);
  free(x->rx_note);
  free(x);
}

/* ---- 0.7: the copies of the secondaries in the zone store (dns_server_internal.h; dns_xfr_store.c) ---- */
_Atomic(const xfr_store_ops_t *) g_xfr_ops;
_Atomic int g_xfr_store_mode;
_Atomic uint64_t g_xfr_pending;
_Atomic int64_t g_xfr_restore_progress_ms;
_Atomic uint64_t g_secondary_stale_answers;

void zone_restore_pending_mark(zone_db_entry_t *e) {
  if (!e || atomic_load_explicit(&g_xfr_store_mode, memory_order_acquire) == XFRM_OFF) return;
  if (!atomic_exchange_explicit(&e->restore_pending, true, memory_order_acq_rel)) atomic_fetch_add_explicit(&g_xfr_pending, 1, memory_order_relaxed);
}
bool zone_restore_pending_clear(zone_db_entry_t *e) {
  if (!e || !atomic_exchange_explicit(&e->restore_pending, false, memory_order_acq_rel)) return false;
  atomic_fetch_sub_explicit(&g_xfr_pending, 1, memory_order_relaxed);
  return true;
}
/* 0.7 P3 (secondary store 3.3): a database secondary or catalog consumer left the registry (its row was deleted or renamed, its kind changed): the restore thread is asked for a pass, whose GC
 * deletes the copy that has no zone any more.  Called with no lock held (the hook only enqueues; nothing of the store is done here) */
static inline bool dbreg_entry_is_db_secondary(const zone_db_entry_t *e) { return e && e->source == ZONE_SRC_DB && e->is_secondary; }
static void dbreg_db_secondary_gone(void) {
  const xfr_store_ops_t *xo = atomic_load_explicit(&g_xfr_ops, memory_order_acquire);
  if (xo && xo->db_gone) xo->db_gone();
}

uint32_t zone_secondary_stale_max(const server_config_t *cfg, const zone_config_t *zcfg, const char *view) {
  zone_veff_t v;
  zone_vopts_effective(cfg, zcfg, view, &v);
  return v.stale_max;
}
/* RFC 8767 §4 (serve stale data when the authoritative answer cannot be had) and §5 (bound the stale period), written for resolvers; KariDNS applies them to a secondary whose
 * expire timer ran out (RFC 1034 §4.3.5): serve-stale yes answers with the data and EDE 3, until secondary-stale-max (when set) has passed after the deadline */
bool zone_expired_serves_stale(const server_config_t *cfg, const zone_config_t *zcfg, const char *view, time_t deadline, time_t now) {
  if (!cfg || !cfg->serve_stale) return false;
  const uint32_t lim = zone_secondary_stale_max(cfg, zcfg, view);
  return lim == 0 || now - deadline <= (time_t)lim;
}

void free_zone_db_entry(zone_db_entry_t *entry) {
  if (!entry) return;
  (void)zone_restore_pending_clear(entry);          /* 0.7: a secondary that leaves before its restore (the gauge) */
  /* (an outbound transfer holds a reference of its own, xfr_entry_hold(): no transfer runs on an entry that is freed) */
  zone_prev_release_on_free(entry);                 /* the version kept for karictl rollback goes with the entry */
  pthread_mutex_destroy(&entry->writer_lock);
  pthread_mutex_destroy(&entry->ixfr_history.lock);
  ixfr_history_clear(&entry->ixfr_history);
  zone_version_t *active = atomic_load_explicit(&entry->rcu.active, memory_order_relaxed);
  if (active && active->counted) zone_bytes_resident_add(zone_resident_class(entry), -(int64_t)active->bytes);   /* (8.1) */
  /* 0.7 (B1): what the entry itself was counted at; an evicted entry's share left the resident total with its version (it is in evicted_bytes) */
  if (atomic_load_explicit(&entry->fixed_charged, memory_order_relaxed) && !entry->evicted_bytes)
    zone_bytes_resident_add(zone_resident_class(entry), -(int64_t)atomic_load_explicit(&entry->fixed_charged, memory_order_relaxed));
  if (entry->evicted_bytes) {                       /* evicted: the active version was moved to the retired total when it left memory */
    zone_bytes_retired_add(zone_bytes_class(entry), -(int64_t)entry->evicted_bytes);
    atomic_fetch_sub_explicit(&g_evict_inflight, (int64_t)entry->evicted_bytes, memory_order_relaxed);
  }
  zone_version_free(active);
  /* a DB zone's settings (the entry owns the current block; replaced ones go through zone_retire_object()) */
  free_zone_config((zone_config_t *)atomic_load_explicit(&entry->dbcfg, memory_order_relaxed));
  zone_x_t *x = atomic_load_explicit(&entry->ext, memory_order_relaxed);
  if (x) zone_x_release(x);
  if (entry->pooled) epool_free(entry);
  else free(entry);
}

/* The views of a snapshot are released; the directories go with the last snapshot that lists them. */
static void snapshot_release_views(zone_db_snapshot_t *snap) {
  if (!snap->views) return;
  for (size_t v = 0; v < snap->view_count; v++) {
    view_snapshot_t *vs = &snap->views[v];
    free(vs->name);
    vs->name = NULL;
    if (vs->match_clients) {
      for (int i = 0; i < vs->match_clients_count; i++) {
        if (vs->match_clients[i]) free(vs->match_clients[i]);
      }
      free(vs->match_clients);
      vs->match_clients = NULL;
    }
    free(vs->match_clients_parsed);
    vs->match_clients_parsed = NULL;
    aml_unref(vs->match_aml);   /* NULL is fine */
    vs->match_aml = NULL;
    if (snap->match_dst) aml_unref(snap->match_dst[v]);
    zdir_unref(vs->dir);
    vs->dir = NULL;
    zdir_unref(atomic_load_explicit(&vs->refd, memory_order_relaxed));
    atomic_store_explicit(&vs->refd, NULL, memory_order_relaxed);
    view_ivdb_free(vs);
  }
  free(snap->match_dst);
  snap->match_dst = NULL;
  free(snap->views);
  snap->views = NULL;
}

/* A snapshot that was never published (an aborted rebuild, a unit test's) is freed at once with its views.  A retired one
 * (gc_retire_locked()) belongs to the reclaim thread, which frees it in order; it is not freed here. */
void free_zone_db_snapshot(zone_db_snapshot_t *snap) {
  if (!snap) return;
  if (snap->gc_queued) {
    syslog(LOG_ERR, "[GC] a retired zone snapshot was handed to free_zone_db_snapshot(); left to the reclaim thread (a bug)");
    return;
  }
  snapshot_release_views(snap);
  garb_free(&snap->garb);
  free(snap);
}

/* ---- the reclaim thread (R1, 0.7).  The process manager forks the Backend, the routers, the database loader and the plugins; a
 * fork while a helper thread runs leaves a multi-threaded parent behind, and the child (which only copies the forking thread) must not
 * start threads of its own then (ThreadSanitizer refuses: "starting new threads after multi-threaded fork").  So in the manager (and
 * in the unit tests) the thread is joinable, ends when the queue is empty, and gc_snapshot_wait_idle() joins it before a fork.  The
 * Backend, which never forks, turns this off right after its fork (gc_snapshot_detach_only()): its thread is started once, detached,
 * and sleeps on g_gc_cond while the queue is empty, for the life of the process. ---- */
#define GC_WARN_MS 60000          /* K-1: a snapshot that waits longer than this is reported */
#define GC_WARN_EVERY_MS 60000    /* and the report is repeated at most this often */
static int64_t g_gc_warn_ms = GC_WARN_MS;
#ifdef KARIDNS_UNIT_TEST
void gc_set_warn_ms_for_test(int64_t ms) { g_gc_warn_ms = ms; }   /* (set while no reclaim thread runs) */
#endif

static bool g_gc_joinable = true;
static pthread_mutex_t g_gc_start_lock = PTHREAD_MUTEX_INITIALIZER;
static bool g_gc_have_tid;        /* g_gc_tid is a joinable thread that was not joined yet (g_gc_start_lock) */
static pthread_t g_gc_tid;
static _Atomic uint64_t g_gc_warnings;
static _Atomic int64_t g_gc_warned_ms; /* the reclaim thread's own: the last report (dns_said_once_per()) */

static size_t zone_retire_recount(void);

void gc_snapshot_detach_only(void) {
  /* (in the child of fork(): only the forking thread exists.  If gc_snapshot_wait_idle() gave up after 30 s the manager's thread may
   * have held the lock or been releasing a snapshot's views; the lock is made anew and that snapshot is given up (its views leak,
   * nothing is freed twice).  A snapshot whose views were released but that was not marked drained yet (between the two steps under
   * the lock) has views == NULL: releasing it again does nothing.) */
  pthread_mutex_init(&g_gc_lock, NULL);
  pthread_mutex_init(&g_gc_start_lock, NULL);
  if (g_gc_cond_ready) gc_cond_init();
  if (g_gc_releasing) {
    g_gc_releasing->views = NULL;
    g_gc_releasing->view_count = 0;
    g_gc_releasing->gc_drained = true;
    g_gc_releasing = NULL;
  }
  /* The thread may also have been in the middle of a dequeue (g_gc_head moved on, g_gc_tail not cleared yet: head NULL and a stale tail,
   * behind which gc_retire_locked() would append where nobody looks, and the thread would never be started) or of an append (the tail
   * not moved to the new last one), with the count off by one.  The chain from g_gc_head is whole in each of these states; tail and
   * count are rebuilt from it.  What the thread had already taken off the chain is lost to this process (leaked, not freed twice). */
  zone_db_snapshot_t *last = NULL;
  size_t n = 0;
  for (zone_db_snapshot_t *q = g_gc_head; q; q = q->gc_next) {
    last = q;
    n++;
  }
  g_gc_tail = last;
  atomic_store_explicit(&g_gc_count, n, memory_order_relaxed);
  /* the count of the zone-version retire stack, likewise: zone_version_retire() counts a node before it pushes it, and
   * zone_retire_process() takes the whole stack off before it frees (or pushes back) its nodes */
  atomic_store_explicit(&g_zone_retire_count, zone_retire_recount(), memory_order_relaxed);
  g_gc_joinable = false;
  g_gc_have_tid = false;
  atomic_store_explicit(&g_gc_running, false, memory_order_relaxed);
}

#ifdef KARIDNS_UNIT_TEST
/* the unit test builds the states that a fork in the middle of the manager's reclaim thread leaves, and looks at what
 * gc_snapshot_detach_only() made of them; joinable: back to the manager's mode for the tests after it */
void gc_queue_set_for_test(zone_db_snapshot_t *head, zone_db_snapshot_t *tail, size_t count, zone_db_snapshot_t *releasing, size_t zone_retire_count) {
  g_gc_head = head;
  g_gc_tail = tail;
  atomic_store_explicit(&g_gc_count, count, memory_order_relaxed);
  g_gc_releasing = releasing;
  atomic_store_explicit(&g_zone_retire_count, zone_retire_count, memory_order_relaxed);
}

void gc_queue_get_for_test(zone_db_snapshot_t **head, zone_db_snapshot_t **tail, size_t *count, zone_db_snapshot_t **releasing, bool *joinable) {
  *head = g_gc_head;
  *tail = g_gc_tail;
  *count = atomic_load_explicit(&g_gc_count, memory_order_relaxed);
  *releasing = g_gc_releasing;
  *joinable = g_gc_joinable;
}
#endif

/* The warning of K-1: what holds the oldest snapshot, if it can be told (the kind of reader slot of the grace period, or the references
 * retained with retain_zone_snapshot()).  Called without g_gc_lock. */
static void gc_warn_stuck(uint64_t retire_epoch, int refs, int64_t age_ms, size_t waiting) {
  char who[192];
  if (rcu_describe_blockers(retire_epoch, who, sizeof(who)) == 0) {
    if (refs > 0)
      snprintf(who, sizeof(who), "%d retained reference(s) (reader_count: a zone transfer, a dynamic update or a control command that holds it)", refs);
    else
      snprintf(who, sizeof(who), "nothing any more (it is freed now)");
  }
  syslog(LOG_WARNING, "[GC] the oldest retired zone snapshot has waited %lld s for its readers (%zu snapshot(s) and %zu retired zone version(s) "
         "waiting to be freed, nothing is freed after it until it goes): held by %s", (long long)(age_ms / 1000), waiting,
         (size_t)atomic_load_explicit(&g_zone_retire_count, memory_order_relaxed), who);
  atomic_fetch_add_explicit(&g_gc_warnings, 1, memory_order_release);   /* (after the line: a test that sees the count reads the line) */
}

static void *gc_reclaim_thread(void *arg) {
  dns_thread_name("kd-gc");
  (void)arg;
  pthread_mutex_lock(&g_gc_lock);
  for (;;) {
    /* a queued snapshot that nobody reads any more: first the grace period of its epoch (after it no reader can take a new reference), then
     * its references.  The epochs grow along the queue, so the first one whose grace period is not over ends the search. */
    zone_db_snapshot_t *s = NULL;
    for (zone_db_snapshot_t *q = g_gc_head; q && !s; q = q->gc_next) {
      if (q->gc_drained) continue;
      if (!rcu_writer_is_safe(q->retire_epoch)) break;
      if (atomic_load_explicit(&q->reader_count, memory_order_acquire) == 0) s = q;
    }
    if (s) {
      g_gc_releasing = s;
      pthread_mutex_unlock(&g_gc_lock);
      snapshot_release_views(s);
      pthread_mutex_lock(&g_gc_lock);
      g_gc_releasing = NULL;
      s->gc_drained = true;
      continue;
    }
    /* the drained snapshots at the head are freed with their garbage, in order */
    zone_db_snapshot_t *done = NULL, **tail = &done;
    while (g_gc_head && g_gc_head->gc_drained) {
      zone_db_snapshot_t *d = g_gc_head;
      g_gc_head = d->gc_next;
      if (!g_gc_head) g_gc_tail = NULL;
      d->gc_next = NULL;
      *tail = d;
      tail = &d->gc_next;
      atomic_store_explicit(&g_gc_count, atomic_load_explicit(&g_gc_count, memory_order_relaxed) - 1, memory_order_relaxed);
    }
    if (done) {
      pthread_mutex_unlock(&g_gc_lock);
      while (done) {
        zone_db_snapshot_t *d = done;
        done = d->gc_next;
        garb_free(&d->garb);
        free(d);
      }
      pthread_mutex_lock(&g_gc_lock);
      continue;
    }
    if (!g_gc_head) {
      if (g_gc_joinable) break;                    /* the manager: the thread ends, gc_snapshot_wait_idle() joins it */
      pthread_cond_wait(&g_gc_cond, &g_gc_lock);
      continue;
    }
    /* the head waits for a reader */
    int64_t now = burst_now_ms();
    int64_t age = now - g_gc_head->gc_retired_ms;
    if (age >= g_gc_warn_ms && dns_said_once_per(&g_gc_warned_ms, now, GC_WARN_EVERY_MS)) {
      uint64_t ep = g_gc_head->retire_epoch;
      int refs = atomic_load_explicit(&g_gc_head->reader_count, memory_order_relaxed);
      size_t waiting = atomic_load_explicit(&g_gc_count, memory_order_relaxed);
      pthread_mutex_unlock(&g_gc_lock);
      gc_warn_stuck(ep, refs, age, waiting);
      pthread_mutex_lock(&g_gc_lock);
      continue;
    }
    /* look again soon: within a millisecond while the wait is young (a reload waits for nothing longer), then every 100 ms; a new
     * snapshot in the queue wakes the thread at once */
    int64_t step_ns = age < 1000 ? 1000000 : 100000000;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    ts.tv_nsec += step_ns;
    if (ts.tv_nsec >= 1000000000) { ts.tv_sec++; ts.tv_nsec -= 1000000000; }
    (void)pthread_cond_timedwait(&g_gc_cond, &g_gc_lock, &ts);
  }
  atomic_store_explicit(&g_gc_running, false, memory_order_release);
  pthread_mutex_unlock(&g_gc_lock);
  return NULL;
}

/* The manager calls it before every fork(): the reclaim thread has drained the queue and is joined (no helper thread runs).  A reader that
 * holds a snapshot for 30 s leaves it running ("forking anyway"), as before.  In the Backend (detached thread) it waits until the queue is
 * empty.  A thread that could not be started is not waited for (nothing would free the queue). */
void gc_snapshot_wait_idle(void) {
  for (int i = 0;; i++) {
    pthread_mutex_lock(&g_gc_lock);
    bool busy = atomic_load_explicit(&g_gc_running, memory_order_relaxed) && (g_gc_joinable || g_gc_head != NULL);
    pthread_mutex_unlock(&g_gc_lock);
    if (!busy) break;
    if (i == 30000) {    /* 30 s: a reader that never leaves; the fork goes on, the thread stays */
      syslog(LOG_WARNING, "[Manager] the snapshot reclaim thread still waits for a reader; forking anyway");
      return;
    }
    struct timespec ts = { 0, 1000000 };
    nanosleep(&ts, NULL);
  }
  pthread_mutex_lock(&g_gc_start_lock);
  if (g_gc_have_tid) {
    pthread_join(g_gc_tid, NULL);
    g_gc_have_tid = false;
  }
  pthread_mutex_unlock(&g_gc_start_lock);
}

/* Start the reclaim thread when snapshots are queued and it does not run.  Called after every publication (outside the rebuild lock) and
 * by the control thread's tick when gc_has_unstarted(): a start that failed is tried again there, and the queue is kept meanwhile. */
void gc_start_pending(void) {
  pthread_once(&g_gc_cond_once, gc_cond_init);
  pthread_mutex_lock(&g_gc_start_lock);
  pthread_mutex_lock(&g_gc_lock);
  bool start = !atomic_load_explicit(&g_gc_running, memory_order_relaxed) && g_gc_head != NULL;
  if (start) atomic_store_explicit(&g_gc_running, true, memory_order_relaxed);   /* claimed */
  pthread_mutex_unlock(&g_gc_lock);
  if (start) {
    if (g_gc_have_tid) {          /* the thread before has ended (it clears g_gc_running last): join it */
      pthread_join(g_gc_tid, NULL);
      g_gc_have_tid = false;
    }
    pthread_t tid;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    if (!g_gc_joinable) pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&tid, &attr, gc_reclaim_thread, NULL) != 0) {
      pthread_mutex_lock(&g_gc_lock);
      atomic_store_explicit(&g_gc_running, false, memory_order_relaxed);
      pthread_mutex_unlock(&g_gc_lock);
      syslog(LOG_ERR, "[Core] cannot start the snapshot reclaim thread; the retired snapshots and their garbage are kept until the next try");
    } else if (g_gc_joinable) {
      g_gc_tid = tid;
      g_gc_have_tid = true;
    }
    pthread_attr_destroy(&attr);
  }
  pthread_mutex_unlock(&g_gc_start_lock);
}

/* (the control thread's tick: no lock) */
bool gc_has_unstarted(void) {
  return atomic_load_explicit(&g_gc_count, memory_order_relaxed) != 0 && !atomic_load_explicit(&g_gc_running, memory_order_relaxed);
}

size_t zdir_gc_queued(void) {
  return atomic_load_explicit(&g_gc_count, memory_order_relaxed);
}

void gc_reclaim_stats(gc_reclaim_stats_t *out) {
  memset(out, 0, sizeof(*out));
  pthread_mutex_lock(&g_gc_lock);
  out->snapshots_waiting = g_gc_head ? atomic_load_explicit(&g_gc_count, memory_order_relaxed) : 0;
  if (g_gc_head) {
    int64_t age = burst_now_ms() - g_gc_head->gc_retired_ms;
    out->oldest_age_ms = age > 0 ? (uint64_t)age : 0;
  }
  pthread_mutex_unlock(&g_gc_lock);
  out->zone_retire_waiting = atomic_load_explicit(&g_zone_retire_count, memory_order_relaxed);
  out->warnings = atomic_load_explicit(&g_gc_warnings, memory_order_acquire);
}

static char *server_load_file_cb(parse_context_t *ctx, const char *rel_path, dev_t *out_dev, ino_t *out_ino) {
    (void)ctx;
    /* O_NONBLOCK: opening a FIFO for reading would wait for a writer (here with writer_lock held); the fstat() below refuses
     * anything but a regular file */
    int fd = open_via_dir_cache(rel_path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK, 0, false);
    if (fd < 0) {
        return NULL;
    }

    {
        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
            close(fd);
            return NULL; // fstat failed or not a regular file, fail-closed
        }
        if (out_dev) *out_dev = st.st_dev;
        if (out_ino) *out_ino = st.st_ino;
    }

    FILE *f = fdopen(fd, "rb");
    if (!f) {
        close(fd);
        return NULL;
    }
    fseek(f, 0, SEEK_END);
    long len = ftell(f);
    if (len < 0 || len > KARIDNS_MAX_CONFIG_FILE_SIZE) {
        fclose(f);
        return NULL;
    }
    fseek(f, 0, SEEK_SET);
    char *buf = malloc(len + 1);
    if (!buf) {
        fclose(f);
        return NULL;
    }
    size_t read_len = fread(buf, 1, len, f);
    fclose(f);
    if (read_len != (size_t)len) {      /* a short read: a truncated $INCLUDE must not be parsed and published */
        free(buf);
        return NULL;
    }
    if (read_len > 0 && memchr(buf, '\0', read_len)) {   /* review Z-2: the parser would stop at it and lose the rest; it says why (EILSEQ) */
        free(buf);
        errno = EILSEQ;
        return NULL;
    }
    buf[read_len] = '\0';
    logev_post(LOGC_ZONELOAD, 2, NULL, 0, "[Zone] zone '%s': $INCLUDE '%s' read (%zu octets)", ctx && ctx->default_origin ? ctx->default_origin : "", rel_path, read_len);
    return buf;
}

#define MAX_PRELINK_TARGETS 256 /* the image's NAME_GLUE flag uses the same number (IMG_MAX_PRELINK_TARGETS) */

/* 公開の通し番号 (zone_publish が増やす)。兄弟ゾーンを調べた時点と、兄弟ゾーンの公開の前後を比べる */
static _Atomic uint64_t g_publish_counter;

/* グルーの対象名 (src の NS/MX/SRV の対象) について、view で引けるゾーンを調べる。自分以外の
 * ゾーン (または無し) になる名前を、そのゾーンの id (無ければ 0) とともに targets / ids に入れ、
 * 見つかった兄弟ゾーンに glue_provider の印を付ける。読み取り区間の中で呼ぶ。 */
static void glue_lookup_siblings(const char *zone_domain, view_snapshot_t *view, const char **targets,
                                 uint64_t *ids, int count) {
  for (int k = 0; k < count; k++) {
    zone_db_entry_t *s = view ? find_zone_in_view(view, targets[k]) : NULL;
    if (s && domain_names_match_ci(s->domain, zone_domain)) s = NULL;
    if (s) atomic_store_explicit(&s->glue_provider, true, memory_order_relaxed);
    ids[k] = s ? s->id : 0;
  }
}

/* ---- 0.7 (B2): which zones can a zone that arrives change the glue of?  (zone_glue_refresh_dependents())
 * The old way set one flag at every first publication and the control thread then walked the whole directory (1,000,000 zones: 65 % of a core while
 * a fetch workload brings thousands of zones a second).  Now an arrival is noted by name and the tick looks only at the zones that can depend on it:
 *  - a zone that CONTAINS the new name (its targets under the zone's own apex, "ns.sub.example" in example): the zones above the new apex, a handful,
 *    are looked at one by one, in the view that holds the new zone and in every view that shares it from there by in-view;
 *  - a zone whose target is OUTSIDE its apex ("ns1.hosting.example" in a customer zone): g_glue_filter, a Bloom filter that holds, for every such
 *    target, the target and each of its parent names (a zone that arrives with one of these names can take the target over).  A name that is not
 *    in the filter cannot change any glue; one that is (or a false positive) falls back to the full walk, as before.
 * Nothing else changes: the full walk stays for what has no name (a zone that left, a sibling that changed, force), and what a refresh does to a zone
 * is the same function.  The filter only grows (a bit is not taken out when a zone goes: a stale bit costs a walk, never a missed one); it is never
 * cleared, which keeps it free of locks: one 64 byte block per name, four bits in it, 1 MiB in all (about 0.05 % false positives at 100,000 distinct
 * outside targets; it fills up, and the arrivals fall back to the walk, with millions).
 * Ordering (why an arrival is never missed): a writer sets the bits of its targets, fences (seq_cst), and only then looks the siblings up
 * (zone_glue_track_build()); a zone that arrives becomes reachable, is noted, and the tick takes the notes, fences, and only then reads the bits.
 * Either the lookup saw the new zone (the glue is right), or it did not, and then the bits are there when the tick reads them. ---- */
#define GLUE_FILTER_BLOCKS (1u << 14)
static _Atomic uint64_t g_glue_filter[GLUE_FILTER_BLOCKS][8];

static void glue_filter_pos(uint32_t h, size_t *block, uint32_t bits[4]) {
  uint64_t x = (uint64_t)h * 0x9E3779B97F4A7C15ull;      /* (the name hash has 32 bits: spread them) */
  x ^= x >> 29;
  x *= 0xBF58476D1CE4E5B9ull;
  x ^= x >> 32;
  *block = (size_t)(x & (GLUE_FILTER_BLOCKS - 1));
  uint64_t y = x >> 14;
  for (int i = 0; i < 4; i++) bits[i] = (uint32_t)((y >> (i * 9)) & 511);
}

static void glue_filter_add(uint32_t h) {
  size_t blk;
  uint32_t bits[4];
  glue_filter_pos(h, &blk, bits);
  for (int i = 0; i < 4; i++) atomic_fetch_or_explicit(&g_glue_filter[blk][bits[i] >> 6], 1ull << (bits[i] & 63), memory_order_relaxed);
}

static bool glue_filter_has(uint32_t h) {
  size_t blk;
  uint32_t bits[4];
  glue_filter_pos(h, &blk, bits);
  for (int i = 0; i < 4; i++)
    if (!(atomic_load_explicit(&g_glue_filter[blk][bits[i] >> 6], memory_order_relaxed) & (1ull << (bits[i] & 63)))) return false;
  return true;
}

/* A zone with the apex `zone_domain` tracks the target `t`.  When t is not under the apex, a zone that arrives at t or at one of its parents can
 * take it over: all of them go into the filter (the root is not: a zone with the root's name always makes the walk). */
static void glue_filter_note_target(const char *zone_domain, const char *t) {
  if (domain_name_is_at_or_below(t, zone_domain)) return;     /* (in the zone: a new zone below it is found from the zones above it) */
  for (const char *s = t; s && *s;) {
    glue_filter_add(dns_name_hash_ci(s));
    const char *dot = strchr_unescaped(s, '.');
    s = dot ? dot + 1 : NULL;
  }
}

/* 公開前の版 (zone_image_freeze() の後) に、兄弟ゾーンのグルーの追跡情報を作る。Additional のグルーの
 * 実体はイメージにある (自分のアドレスは NAME_GLUE の印、兄弟のアドレスは応答のたびに兄弟から引く:
 * append_glue_records の 3.)。ここで作るのは、NS/MX/SRV の対象名のうち兄弟ゾーンにありうるものと、そのとき引けた
 * 兄弟の id だけ (S2: 兄弟が変わったらこのゾーンの応答の版を上げる)。兄弟ゾーンを引くので、呼び出し側は
 * 読み取り区間に入れる。対象名は先頭の MAX_PRELINK_TARGETS 個 (ファイルの順、重複を除く) で、additional-from-auth yes
 * のときだけ追跡する。 */
void zone_glue_track_build(zone_version_t *ver, const char *zone_domain, view_snapshot_t *view,
                           additional_from_auth_t policy) {
  if (!ver) return;
  if (ver->glue) ver->bytes -= ver->glue->bytes;     /* (the block the version had) */
  free(ver->glue);
  ver->glue = NULL;
  const zone_image_t *img = ver->image;
  if (!img || img->n_rrs == 0 || !zone_domain || policy != ADDITIONAL_AUTH_YES) return;

  char tmp[DNS_NAME_TEXT_SIZE];
  char *pool = NULL;
  size_t pool_len = 0, pool_cap = 0;
  uint32_t offs[MAX_PRELINK_TARGETS];
  int n = 0;
  for (uint32_t seq = 0; seq < img->n_rrs && n < MAX_PRELINK_TARGETS; seq++) {
    uint32_t k = zone_image_seq_rr(img, seq);
    uint16_t t = zone_image_rr_type(img, k);
    if (t != 2 && t != 15 && t != 33) continue;
    if (zone_image_rrs(img)[k].flags & ZONE_IMAGE_RR_RAW) continue; /* 生の RDATA に対象名の文字列は無い */
    if (zone_image_rr_target(img, k, tmp, sizeof(tmp)) != 0 || tmp[0] == '\0') continue;
    bool dup = false;
    for (int j = 0; j < n && !dup; j++) dup = domain_names_match_ci(pool + offs[j], tmp);
    if (dup) continue;
    glue_filter_note_target(zone_domain, tmp);   /* (before the siblings are looked up below: see the ordering note at g_glue_filter) */
    size_t l = strlen(tmp) + 1;
    if (pool_len + l > pool_cap) {
      size_t nc = pool_cap ? pool_cap * 2 : 256;
      while (nc < pool_len + l) nc *= 2;
      char *np = realloc(pool, nc);
      if (!np) { free(pool); return; }
      pool = np;
      pool_cap = nc;
    }
    memcpy(pool + pool_len, tmp, l);
    offs[n++] = (uint32_t)pool_len;
    pool_len += l;
  }
  atomic_thread_fence(memory_order_seq_cst);   /* the filter bits are visible before the siblings are looked up: an arrival that this lookup misses finds the bits */
  if (n > 0) {
    size_t head = (sizeof(zone_glue_t) + 7) & ~(size_t)7;
    size_t gbytes = head + (size_t)n * sizeof(uint64_t) + (size_t)n * sizeof(char *) + pool_len;
    zone_glue_t *g = malloc(gbytes);
    if (g) {
      g->bytes = dns_alloc_size(g, gbytes);
      g->built_at = atomic_load_explicit(&g_publish_counter, memory_order_seq_cst);
      g->count = n;
      g->cut = n == MAX_PRELINK_TARGETS;
      g->ids = (uint64_t *)(void *)((char *)g + head);
      g->targets = (const char **)(void *)(g->ids + n);
      char *strs = (char *)(g->targets + n);
      memcpy(strs, pool, pool_len);
      for (int k = 0; k < n; k++) g->targets[k] = strs + offs[k];
      glue_lookup_siblings(zone_domain, view, g->targets, g->ids, n);
      ver->glue = g;
      ver->bytes += g->bytes;                              /* D1a (8.1): the glue is part of what the version holds */
    }
  }
  free(pool);
}

/* ---- S2: 解放待ちの版、公開、兄弟ゾーンの変更の反映 ----
 * S5 B-3: 公開した版は 1 つずつ malloc した zone_version_t で、書き込みは新しい版を作って公開する (standby の再利用は無い)。
 * 公開で退いた版は解放待ちに積み、猶予期間の後で制御スレッド (またはまとめて読み込む再構築) が解放する。
 * 積むのは複数のスレッド (制御、転送、UPDATE のワーカー) なので lock-free のスタックにし、
 * 取り出しはスタック全体を交換して行う。 */
typedef struct zone_retire_s {
  struct zone_retire_s *next;
  zone_db_entry_t *entry; /* 参照を 1 つ持つ */
  zone_version_t *ver;    /* 公開で退いた版。NULL なら obj / free_fn の項目 (zone_retire_object()) */
  void *obj;              /* ver が NULL のときに free_fn で解放する物 (ゾーン単位の設定など) */
  void (*free_fn)(void *);
  uint64_t epoch;
  bool from_prev;         /* ver was a zone's prev dropped under memory pressure: g_prev_inflight counts its bytes until it is freed */
  int64_t retired_ms;     /* burst_now_ms() when it was put on the stack (a version: whether it is held, zone_retire_process()) */
  bool held;              /* its version's bytes are in g_zbytes_retired_held (from the pass that found it held until it is freed) */
} zone_retire_t;

static _Atomic(zone_retire_t *) g_zone_retire_head;
static _Atomic uint64_t g_zone_entry_id;
static _Atomic bool g_glue_dirty;

uint64_t zone_entry_next_id(void) {
  return atomic_fetch_add_explicit(&g_zone_entry_id, 1, memory_order_relaxed) + 1;
}

uint64_t zone_entry_last_id(void) { return atomic_load_explicit(&g_zone_entry_id, memory_order_acquire); }

/* ---- D1a (design 8.1): what the published zone versions hold, in bytes.  A version records its size when it is frozen
 * (zone_version_new(): the version and its image; zone_glue_track_build(): the glue block), an IXFR difference when it is stored.  The
 * totals are per kind of zone (database zones, the others) and cover what the zones serve now (resident: the active versions and the
 * IXFR histories) and what was replaced but is not freed yet (retired: the versions on the retire stack, which a reader or a transfer
 * can still hold).  Nothing limits them yet; karictl status / dbstatus show them. ---- */
static _Atomic int64_t g_zbytes_resident[ZBYTES_CLASSES], g_zbytes_retired[ZBYTES_CLASSES], g_zbytes_previous[ZBYTES_CLASSES];
static _Atomic uint64_t g_prev_inflight;     /* ZBYTES_DB: bytes of previous versions that the cache manager dropped and the retire stack has not freed yet */

int zone_bytes_class(const zone_db_entry_t *e) {
  return e->source == ZONE_SRC_DB ? ZBYTES_DB : ZBYTES_OTHER;
}

/* (source and is_secondary are set before an entry has its first version and never change: a change of kind makes a new entry, so what is added under a class is given back under it) */
int zone_resident_class(const zone_db_entry_t *e) {
  return e->source == ZONE_SRC_DB && e->is_secondary ? ZBYTES_DB_SEC : zone_bytes_class(e);
}
static _Atomic int64_t g_zbytes_db_sec;      /* of g_zbytes_resident[ZBYTES_DB]: the secondaries and catalog consumers */
uint64_t zone_bytes_db_sec(void) {
  const int64_t v = atomic_load_explicit(&g_zbytes_db_sec, memory_order_relaxed);
  return v > 0 ? (uint64_t)v : 0;
}

static _Atomic uint64_t g_zbytes_underflow;
uint64_t zone_bytes_underflows(void) { return atomic_load_explicit(&g_zbytes_underflow, memory_order_relaxed); }

/* The totals are signed on purpose: a total that would go below zero is a bug (a version counted out twice), and zone_bytes_get() would hide it by
 * clamping.  It is counted here (the tests assert that it stays 0) and logged once. */
static void zone_bytes_note_underflow(int64_t now_value) {
  if (now_value >= 0) return;
  if (atomic_fetch_add_explicit(&g_zbytes_underflow, 1, memory_order_relaxed) == 0)
    syslog(LOG_ERR, "[Zone] the zone byte totals went below zero (%lld): a version was counted out twice", (long long)now_value);
}

void zone_bytes_resident_add(int cls, int64_t delta) {
  if (cls == ZBYTES_DB_SEC) {
    zone_bytes_note_underflow(atomic_fetch_add_explicit(&g_zbytes_db_sec, delta, memory_order_relaxed) + delta);
    cls = ZBYTES_DB;
  }
  zone_bytes_note_underflow(atomic_fetch_add_explicit(&g_zbytes_resident[cls], delta, memory_order_relaxed) + delta);
}

static void zone_bytes_retired_add(int cls, int64_t delta) {
  zone_bytes_note_underflow(atomic_fetch_add_explicit(&g_zbytes_retired[cls], delta, memory_order_relaxed) + delta);
}

static void zone_bytes_previous_add(int cls, int64_t delta) {
  zone_bytes_note_underflow(atomic_fetch_add_explicit(&g_zbytes_previous[cls], delta, memory_order_relaxed) + delta);
}

void zone_bytes_get(int cls, zone_bytes_t *out) {
  int64_t r = atomic_load_explicit(&g_zbytes_resident[cls], memory_order_relaxed);
  int64_t t = atomic_load_explicit(&g_zbytes_retired[cls], memory_order_relaxed);
  int64_t p = atomic_load_explicit(&g_zbytes_previous[cls], memory_order_relaxed);
  out->resident = r > 0 ? (uint64_t)r : 0;
  out->retired = t > 0 ? (uint64_t)t : 0;
  out->previous = p > 0 ? (uint64_t)p : 0;
}

static void zone_retire_push(zone_retire_t *r) {
  zone_retire_t *h = atomic_load_explicit(&g_zone_retire_head, memory_order_relaxed);
  do {
    r->next = h;
  } while (!atomic_compare_exchange_weak_explicit(&g_zone_retire_head, &h, r, memory_order_release,
                                                  memory_order_relaxed));
}

static void zone_entry_unref(zone_db_entry_t *e) {
  if (atomic_fetch_sub_explicit(&e->snapshot_refs, 1, memory_order_acq_rel) == 1) free_zone_db_entry(e);
}

/* R11: an outbound transfer holds its zone entry with a reference of its own (the entry outlives the stream whatever happens to the zone meanwhile:
 * removed by a reconfig, a new type, replaced in the database) and counts itself in active_axfr (a transfer runs: the cache manager does not evict the
 * zone, dbreg_evict_locked()).  Taken where the entry is known to be alive (a read section on a snapshot that lists it, or the registry lock); no
 * lock, no allocation (the TCP dispatch takes it).  The release gives both back; the last reference frees the entry. */
void xfr_entry_hold(zone_db_entry_t *e) {
  atomic_fetch_add_explicit(&e->snapshot_refs, 1, memory_order_relaxed);
  atomic_fetch_add_explicit(&e->active_axfr, 1, memory_order_acq_rel);
}

void xfr_entry_release(zone_db_entry_t *e) {
  atomic_fetch_sub_explicit(&e->active_axfr, 1, memory_order_acq_rel);
  zone_entry_unref(e);
}

/* the nodes on the retire stack (gc_snapshot_detach_only(), in the child of fork(): no other thread) */
static size_t zone_retire_recount(void) {
  size_t n = 0;
  for (zone_retire_t *r = atomic_load_explicit(&g_zone_retire_head, memory_order_acquire); r; r = r->next) n++;
  return n;
}

/* 解放待ちを処理する。wait なら最も新しい世代まで猶予期間を少しだけ待つ (再構築や DB の取り込みの途中でまとめて解放し、メモリを抑える)。
 * 読み取り区間の外から呼ぶこと。まだ解放できないもの (読み手、転送中、writer が使用中) は積み直す。
 * The wait only bounds memory (0.7): it is at most ZONE_RETIRE_WAIT_MS, and once it did not end in time the following calls do not wait for
 * ZONE_RETIRE_BACKOFF_MS (a rebuild of many zones does not pay the budget again every 1024 zones).  A reader that stays in its section costs
 * memory -- the nodes stay on the stack, `retired zone versions waiting` counts them, the control tick and the next call free them -- never the
 * time of the reload, the ingest batch or the control thread.  Nothing is freed before its grace period and its pins, as before. */
#define ZONE_RETIRE_WAIT_MS 50
#define ZONE_RETIRE_BACKOFF_MS 1000
static _Atomic int64_t g_retire_nowait_until_ms;    /* burst_now_ms() before which a wait is not tried again */
/* 0.7 (memory-limit, option B): the bytes of retired versions that a reader or a transfer holds -- versions on the retire stack that a pass kept
 * and that were retired more than ZONE_RETIRE_HELD_MS ago.  Taking zones out of memory or leaving a batch's zones out cannot free them (only the
 * reader's leaving does), so the cache manager does not count them (dbreg_cache_used_bytes()); a version retired a moment ago, whose grace period is
 * simply not over yet, is counted as before, and so is a previous version dropped under pressure (from_prev: g_prev_inflight already subtracts it,
 * it is not counted out twice).  A pass marks a node held the first time it finds it so (a short wait that did not end while the node was not safe,
 * or an age of ZONE_RETIRE_HELD_MS), and the node stays held until a pass frees it: the gauge is the sum of the held nodes, added when one is
 * marked and taken off when it is freed, so a later pass that does not wait, a pass that finds the stack empty because another thread has taken
 * it, and two passes at the same time all leave it right (a node is in one pass at a time: the passes take the whole stack off).  A version that a
 * stalled outbound transfer pins (xfr_refs, R11) or an inbound transfer keeps is held memory of the same kind. */
#define ZONE_RETIRE_HELD_MS 1000
static int64_t g_retire_held_ms = ZONE_RETIRE_HELD_MS;
static _Atomic uint64_t g_zbytes_retired_held[ZBYTES_CLASSES];
uint64_t zone_bytes_retired_held(int cls) { return atomic_load_explicit(&g_zbytes_retired_held[cls], memory_order_relaxed); }
#ifdef KARIDNS_UNIT_TEST
void zone_retire_held_ms_set_for_test(int64_t ms) { g_retire_held_ms = ms; }
#endif
/* (the pass that owns r: a version, not a dropped previous one, counted once) */
static void zone_retire_mark_held(zone_retire_t *r) {
  if (!r->ver || r->from_prev || r->held) return;
  r->held = true;
  atomic_fetch_add_explicit(&g_zbytes_retired_held[zone_bytes_class(r->entry)], (uint64_t)r->ver->bytes, memory_order_relaxed);
}
/* the (kept, freed) counts of the last debug-2 line of zone_retire_process(), shared by its callers; UINT64_MAX: none since the stack was empty */
static _Atomic uint64_t g_retire_last_counts = UINT64_MAX;
uint64_t zone_retire_process(bool wait) {
  zone_retire_t *list = atomic_exchange_explicit(&g_zone_retire_head, NULL, memory_order_acquire);
  if (!list) {
    atomic_store_explicit(&g_retire_last_counts, UINT64_MAX, memory_order_relaxed);   /* (the next non-empty state is logged) */
    return 0;
  }
  uint64_t max_epoch = 0;
  for (zone_retire_t *r = list; r; r = r->next) {
    if (r->epoch > max_epoch) max_epoch = r->epoch;
  }
  bool all_safe;
  const char *how = "no wait";               /* (what the debug line says about the grace period) */
  if (wait && burst_now_ms() >= atomic_load_explicit(&g_retire_nowait_until_ms, memory_order_relaxed)) {
    all_safe = rcu_writer_try_wait(max_epoch, ZONE_RETIRE_WAIT_MS);
    how = all_safe ? "the grace period is over" : "the grace period did not end within the short wait (readers in their sections)";
    if (!all_safe) atomic_store_explicit(&g_retire_nowait_until_ms, burst_now_ms() + ZONE_RETIRE_BACKOFF_MS, memory_order_relaxed);
  } else {
    all_safe = rcu_writer_is_safe(max_epoch);
    if (wait) how = "no wait (after a short wait that did not end, none is tried for a second)";
  }
  unsigned n_freed = 0, n_kept = 0;          /* (the debug 2 line of the batch) */
  uint64_t freed_bytes = 0;
  const int64_t now_ms = burst_now_ms();
  const bool reader_stays = wait && !all_safe;    /* (the short wait did not end, or a recent one did not: a reader stays in its section) */
  while (list) {
    zone_retire_t *r = list;
    list = r->next;
    zone_db_entry_t *e = r->entry;
    if (!all_safe && !rcu_writer_is_safe(r->epoch)) {
      if (reader_stays || now_ms - r->retired_ms >= g_retire_held_ms) zone_retire_mark_held(r);
      zone_retire_push(r);
      n_kept++;
      continue;
    }
    /* 受信中の転送は entry の物を読み取り区間の外で使い続ける。送信中の転送 (R11) は自分の版だけを xfr_refs で押さえ、
     * 設定などは開始時の短い読み取り区間で写してあるので、その版のほかは引き止めない */
    if (atomic_load_explicit(&e->is_transferring, memory_order_acquire) ||
        (r->ver && atomic_load_explicit(&r->ver->xfr_refs, memory_order_acquire) > 0)) {
      if (now_ms - r->retired_ms >= g_retire_held_ms) zone_retire_mark_held(r);   /* (a transfer's pin: by its age) */
      zone_retire_push(r);
      n_kept++;
      continue;
    }
    n_freed++;
    if (r->ver) {
      freed_bytes += r->ver->bytes;
      zone_bytes_retired_add(zone_bytes_class(e), -(int64_t)r->ver->bytes);     /* freed now: no longer retired */
      if (r->held) atomic_fetch_sub_explicit(&g_zbytes_retired_held[zone_bytes_class(e)], (uint64_t)r->ver->bytes, memory_order_relaxed);
      if (r->from_prev) atomic_fetch_sub_explicit(&g_prev_inflight, (uint64_t)r->ver->bytes, memory_order_relaxed);
      zone_version_free(r->ver);
    } else {
      r->free_fn(r->obj);
    }
    zone_entry_unref(e);
    free(r);
    atomic_fetch_sub_explicit(&g_zone_retire_count, 1, memory_order_relaxed);
  }
  /* debug 2, once per change: a node that a transfer keeps (R11: up to max-transfer-time-out, or an inbound transfer) would otherwise make the same
   * line at every control tick.  The last numbers are shared by the threads that call this (the control thread, a reload, the ingest thread). */
  const uint64_t counts = ((uint64_t)n_kept << 32) | n_freed;
  if (atomic_exchange_explicit(&g_retire_last_counts, counts, memory_order_relaxed) != counts)
    logev_post(LOGC_GENERAL, 2, NULL, 0, "[GC] retired zone versions: %u freed (%llu bytes), %u kept for readers or a running transfer (epoch %llu, %s)", n_freed,
               (unsigned long long)freed_bytes, n_kept, (unsigned long long)max_epoch, how);
  return counts;
}

/* entry に属する物 obj を、世代 epoch の猶予期間が過ぎ、かつ entry が転送の受信中でなくなってから free_fn(obj) で解放する
 * (退いた版と同じ解放待ちの積み方。送信中の転送は設定を開始時の読み取り区間で写すので、obj を引き止めない: R11)。epoch は obj を読み手から外した公開 (rcu_writer_publish()) が
 * 返した世代。積むのは複数のスレッドから呼べる。成功すると entry の参照を 1 つ持ち、解放のときに手放す。
 * 戻り値 true なら以後の解放は zone_retire_process() が行う。false は積めなかった (メモリ不足) ことを示し、
 * obj は呼び出し側に残る (解放も参照も行っていない)。 */
bool zone_retire_object(zone_db_entry_t *entry, void *obj, void (*free_fn)(void *), uint64_t epoch) {
  if (!entry || !obj || !free_fn) return false;
  zone_retire_t *r = calloc(1, sizeof(*r));
  if (!r) return false;
  atomic_fetch_add_explicit(&entry->snapshot_refs, 1, memory_order_relaxed);
  r->entry = entry;
  r->obj = obj;
  r->free_fn = free_fn;
  r->epoch = epoch;
  atomic_fetch_add_explicit(&g_zone_retire_count, 1, memory_order_relaxed);
  zone_retire_push(r);
  return true;
}

/* A version that no reader can reach any more (it left rcu.active at `epoch`, or it was a zone's prev): the retire stack frees it after the grace period, once no
 * AXFR reads it.  Its bytes are counted as retired until then.  Ownership passes to the stack; when the stack cannot take it (no memory) it is freed here after
 * the grace period, or, if a transfer may still read it, leaked with a log line.  from_prev: g_prev_inflight counts it until it is freed. */
static void zone_version_retire(zone_db_entry_t *entry, zone_version_t *old, uint64_t epoch, bool from_prev) {
  int zb = zone_bytes_class(entry);
  zone_retire_t *r = calloc(1, sizeof(*r));
  if (r) {
    atomic_fetch_add_explicit(&entry->snapshot_refs, 1, memory_order_relaxed);
    r->entry = entry;
    r->ver = old;
    r->epoch = epoch;
    r->from_prev = from_prev;
    r->retired_ms = burst_now_ms();
    zone_bytes_retired_add(zb, (int64_t)old->bytes);   /* until zone_retire_process() frees it */
    if (from_prev) atomic_fetch_add_explicit(&g_prev_inflight, (uint64_t)old->bytes, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_zone_retire_count, 1, memory_order_relaxed);
    zone_retire_push(r);
  } else if (rcu_writer_wait_until_safe_in_reader(epoch, 60000) &&       /* (first the grace period: after it no transfer can pin `old` any more) */
             !atomic_load_explicit(&old->xfr_refs, memory_order_acquire) &&
             !atomic_load_explicit(&entry->is_transferring, memory_order_acquire)) {
    zone_version_free(old); /* 積めないときは、ここで猶予期間を待って解放する */
  } else {
    zone_bytes_retired_add(zb, (int64_t)old->bytes);   /* leaked: it stays counted */
    syslog(LOG_ERR, "[Zone] zone '%s': out of memory retiring the previous version; it is leaked", entry->domain);
  }
}

/* ---- karictl rollback: entry->prev (see dns_server_internal.h) ----
 * The entries that hold a prev are on a list per class of zone, ordered by the time the prev is dropped (the insertion looks at most PREV_SCAN_BACK entries back
 * from the tail, so an entry with a much shorter window than the rest may sit a little late).  The list is for the control thread's tick (window over) and
 * the cache manager (memory limit: the oldest first); it holds no reference of an entry: the entry takes itself off when it is freed (free_zone_db_entry()),
 * and a walker takes a reference only while the entry is alive.  Lock order: entry->writer_lock, then g_prev_lock (innermost). */
#define PREV_SCAN_BACK 64
#define PREV_BATCH 128
#define PREV_EXPIRE_MAX 16384         /* previous versions one tick drops at most (the rest go on the next tick) */
static pthread_mutex_t g_prev_lock = PTHREAD_MUTEX_INITIALIZER;
static zone_db_entry_t *g_prev_head[ZBYTES_CLASSES], *g_prev_tail[ZBYTES_CLASSES];

static void prev_list_add_locked(zone_db_entry_t *e) {
  int cls = zone_bytes_class(e);
  zone_x_t *ex = zone_x(e);
  time_t dl = atomic_load_explicit(&ex->prev_deadline, memory_order_relaxed);
  zone_db_entry_t *at = g_prev_tail[cls];
  for (int n = 0; at && n < PREV_SCAN_BACK && atomic_load_explicit(&zone_x(at)->prev_deadline, memory_order_relaxed) > dl; n++) at = zone_x(at)->prev_prev;
  ex->prev_prev = at;
  ex->prev_next = at ? zone_x(at)->prev_next : g_prev_head[cls];
  if (ex->prev_next) zone_x(ex->prev_next)->prev_prev = e;
  else g_prev_tail[cls] = e;
  if (at) zone_x(at)->prev_next = e;
  else g_prev_head[cls] = e;
  ex->prev_linked = true;
}

static void prev_list_del_locked(zone_db_entry_t *e) {
  int cls = zone_bytes_class(e);
  zone_x_t *ex = zone_x(e);
  if (ex->prev_prev) zone_x(ex->prev_prev)->prev_next = ex->prev_next;
  else g_prev_head[cls] = ex->prev_next;
  if (ex->prev_next) zone_x(ex->prev_next)->prev_prev = ex->prev_prev;
  else g_prev_tail[cls] = ex->prev_prev;
  ex->prev_next = ex->prev_prev = NULL;
  ex->prev_linked = false;
}

/* the serial of the SOA at the apex of a version's image (0: none) */
static uint32_t version_serial(const zone_version_t *v) {
  zone_image_soa_t nums;
  uint32_t rr = v && v->image ? zone_image_apex_soa(v->image) : ZONE_IMAGE_NONE;
  if (rr == ZONE_IMAGE_NONE || zone_image_soa(v->image, rr, NULL, 0, NULL, 0, &nums) != 0) return 0;
  return nums.serial;
}

/* The prev of the entry is not wanted any more (the writer_lock is held): it goes to the retire stack.  Returns the bytes it held (0: there was none). */
static uint64_t zone_prev_drop_locked(zone_db_entry_t *e, bool from_pressure) {
  zone_x_t *ex = zone_x(e);
  zone_version_t *p = ex ? ex->prev : NULL;
  if (!p) return 0;
  ex->prev = NULL;
  pthread_mutex_lock(&g_prev_lock);
  if (ex->prev_linked) prev_list_del_locked(e);
  pthread_mutex_unlock(&g_prev_lock);
  atomic_store_explicit(&ex->prev_bytes, 0, memory_order_relaxed);
  atomic_store_explicit(&ex->prev_serial, 0, memory_order_relaxed);
  zone_bytes_previous_add(zone_bytes_class(e), -(int64_t)p->bytes);
  uint64_t bytes = p->bytes;
  zone_version_retire(e, p, ex->prev_epoch, from_pressure);
  return bytes;
}

/* old (just replaced; it left rcu.active at `epoch`) becomes the prev of the entry for `secs` seconds; the prev of an earlier publication goes (writer_lock held) */
static void zone_prev_set_locked(zone_db_entry_t *e, zone_version_t *old, uint64_t epoch, uint32_t secs) {
  (void)zone_prev_drop_locked(e, false);
  zone_x_t *ex = zone_x_need(e);
  if (!ex) {                                      /* (no memory for the extension: the version is not kept) */
    zone_version_retire(e, old, epoch, false);
    return;
  }
  ex->prev = old;
  ex->prev_epoch = epoch;
  atomic_store_explicit(&ex->prev_serial, version_serial(old), memory_order_relaxed);
  atomic_store_explicit(&ex->prev_bytes, old->bytes, memory_order_relaxed);
  zone_bytes_previous_add(zone_bytes_class(e), (int64_t)old->bytes);
  pthread_mutex_lock(&g_prev_lock);
  atomic_store_explicit(&ex->prev_deadline, time(NULL) + (time_t)secs, memory_order_relaxed);
  prev_list_add_locked(e);
  pthread_mutex_unlock(&g_prev_lock);
}

/* free_zone_db_entry(): nobody else can reach the entry */
static void zone_prev_release_on_free(zone_db_entry_t *entry) {
  zone_x_t *ex = zone_x(entry);
  if (!ex) return;
  if (ex->prev_linked) {
    pthread_mutex_lock(&g_prev_lock);
    prev_list_del_locked(entry);
    pthread_mutex_unlock(&g_prev_lock);
  }
  if (ex->prev) {
    zone_bytes_previous_add(zone_bytes_class(entry), -(int64_t)ex->prev->bytes);
    zone_version_free(ex->prev);
    ex->prev = NULL;
  }
}

/* a reference of the entry for a walker of the list, unless the entry is being freed (its count is 0: it waits for g_prev_lock to take itself off) */
static bool entry_ref_if_live(zone_db_entry_t *e) {
  int r = atomic_load_explicit(&e->snapshot_refs, memory_order_relaxed);
  while (r > 0)
    if (atomic_compare_exchange_weak_explicit(&e->snapshot_refs, &r, r + 1, memory_order_acq_rel, memory_order_relaxed)) return true;
  return false;
}

/* Drop the previous versions of class cls.  expire (now): those whose time is over, at most PREV_EXPIRE_MAX; pressure: the oldest first until `want` bytes are
 * dropped.  An entry whose writer_lock is busy is left for the next time.  Returns the bytes dropped. */
static uint64_t prev_sweep(int cls, bool pressure, time_t now, uint64_t want) {
  zone_db_entry_t *batch[PREV_BATCH];
  uint64_t freed = 0;
  size_t skip = 0, dropped = 0;       /* skip: entries at the head that were looked at and stay (busy, being freed) */
  for (;;) {
    size_t n = 0;
    uint64_t planned = 0;
    pthread_mutex_lock(&g_prev_lock);
    zone_db_entry_t *e = g_prev_head[cls];
    for (size_t k = 0; k < skip && e; k++) e = zone_x(e)->prev_next;
    for (; e && n < PREV_BATCH; e = zone_x(e)->prev_next) {
      if (pressure ? freed + planned >= want : atomic_load_explicit(&zone_x(e)->prev_deadline, memory_order_relaxed) > now) break;
      if (!entry_ref_if_live(e)) {
        skip++;                        /* (it leaves the list by itself) */
        continue;
      }
      batch[n++] = e;
      planned += atomic_load_explicit(&zone_x(e)->prev_bytes, memory_order_relaxed);
    }
    pthread_mutex_unlock(&g_prev_lock);
    if (n == 0) break;
    for (size_t i = 0; i < n; i++) {
      e = batch[i];
      if (pthread_mutex_trylock(&e->writer_lock) != 0) {
        skip++;
      } else {
        if (zone_xr(e)->prev && (pressure || atomic_load_explicit(&zone_x(e)->prev_deadline, memory_order_relaxed) <= now)) {
          freed += zone_prev_drop_locked(e, pressure);
          dropped++;
        }
        pthread_mutex_unlock(&e->writer_lock);
      }
      zone_entry_unref(e);              /* (the last reference frees the entry, which takes itself off the list: g_prev_lock is not held here) */
    }
    if (pressure ? freed >= want : dropped >= PREV_EXPIRE_MAX) break;
  }
  return freed;
}

void zone_prev_expire(time_t now) {
  for (int cls = 0; cls < ZBYTES_CLASSES; cls++) (void)prev_sweep(cls, false, now, 0);
}

uint64_t zone_prev_free_oldest(int cls, uint64_t want) {
  return want ? prev_sweep(cls, true, 0, want) : 0;
}

uint64_t zone_prev_inflight(void) { return atomic_load_explicit(&g_prev_inflight, memory_order_relaxed); }

/* Is it the same content (same size, same bytes)?  The image is one block without pointers, and the same input makes the same bytes.  A false answer for equal
 * content only costs a prev that equals the active version. */
static bool version_same_image(const zone_version_t *a, const zone_version_t *b) {
  return a && b && a->image && b->image && a->image->total_size == b->image->total_size &&
         memcmp(a->image, b->image, a->image->total_size) == 0;
}

/* 0.7 (B1): what a zone costs in memory besides its versions, counted in the zone memory totals (and so weighed against memory-limit) while the entry
 * has a resident version: the block of the entry and its name (the allocator's own size, create_new_zone_entry()), the lock the entry's writer_lock
 * makes (libthr on FreeBSD allocates a ~112 octet block of its own for every mutex, measured on 15.1; glibc keeps the mutex inside the struct, so it is
 * already in the block), and for a database zone its settings block with the two strings (what an interned settings object holds is shared and not
 * counted).  The IXFR history's lock is not made until it is used; what the history holds is counted by its differences.  An entry that
 * create_new_zone_entry() did not make (a unit test's, on the stack) has no block size and costs nothing here.  It is worked out once, when the first
 * version is counted (the settings block can be replaced by another of about the same size: the figure stays what it was, so that what is given
 * back is what was counted). */
#if defined(__FreeBSD__)
#define ZONE_LOCK_BYTES 112u
#else
#define ZONE_LOCK_BYTES 0u
#endif
uint32_t zone_entry_fixed_now(const zone_db_entry_t *e) {
  if (e->block_bytes == 0) return 0;
  /* a light entry has no lock block until the lock is first used, and its extension is made when something needs it (the slot is counted, not what may come) */
  uint64_t n = (uint64_t)e->block_bytes + (e->light ? 0u : ZONE_LOCK_BYTES);
  const zone_x_t *x = zone_x(e);
  if (x) n += dns_alloc_size(x, sizeof(*x));
  const zone_config_t *dc = e->source == ZONE_SRC_DB ? atomic_load_explicit(&e->dbcfg, memory_order_acquire) : NULL;
  if (dc) n += dc->alloc_bytes;                       /* (worked out where the block was allocated, so that this never asks the allocator about a block it may not own: a unit test's settings on the stack) */
  return n > UINT32_MAX ? UINT32_MAX : (uint32_t)n;
}

static _Atomic(void (*)(const char *, const char *)) g_published;
_Atomic unsigned g_published_secondaries;
static _Atomic(void (*)(zone_db_entry_t *, zone_version_t *)) g_replaced;
void zone_replaced_hook(void (*f)(zone_db_entry_t *e, zone_version_t *old)) { atomic_store_explicit(&g_replaced, f, memory_order_release); }
void zone_published_hook(void (*f)(const char *view, const char *zone)) { atomic_store_explicit(&g_published, f, memory_order_release); }
void zone_published_say(const char *view, const char *zone) {
  void (*const tell)(const char *, const char *) = atomic_load_explicit(&g_published, memory_order_acquire);
  if (tell) tell(view, zone);
}

/* next を公開する。entry->writer_lock を持って呼ぶ (S2)。退いた版は解放待ちに積む (S5 B-3: 版は heap のものだけ。
 * 空の版とテストが自分で持つ版は積まない)。他のゾーンのグルーに使われているゾーン、または初めて公開するゾーン
 * なら、制御スレッドに依存するゾーンの応答の版の更新を頼む。
 * keep_prev_secs >= 0 (a zone-file reload or a database install): the replaced version becomes the zone's prev for that long, unless the zone is
 * published with the very content it had (then the prev stays what it was: a second `reload` of an unchanged zone must not push the good version out);
 * 0 keeps none and drops the prev of an earlier publication.  < 0 (a dynamic UPDATE, a rollback): prev is not touched. */
static void zone_published(zone_db_entry_t *entry, zone_version_t *old, zone_version_t *next, uint64_t epoch, int64_t keep_prev_secs, bool keep);
void zone_publish_ex(zone_db_entry_t *entry, zone_version_t *next, int64_t keep_prev_secs) {
  zone_version_t *old = atomic_load_explicit(&entry->rcu.active, memory_order_acquire);
  /* decided before the publish (the old version is still the active one, so nobody frees it meanwhile) */
  const bool keep = keep_prev_secs > 0 && old != next && old->heap && old->image && old->image->n_rrs > 0 && !version_same_image(old, next);
  zone_published(entry, old, next, rcu_writer_publish(&entry->rcu.active, next), keep_prev_secs, keep);
}

/* next is in place of old, which nobody finds any more who enters a read section after `epoch` */
static void zone_published(zone_db_entry_t *entry, zone_version_t *old, zone_version_t *next, uint64_t epoch, int64_t keep_prev_secs, bool keep) {
  void (*const kept)(zone_db_entry_t *, zone_version_t *) = atomic_load_explicit(&g_replaced, memory_order_acquire);
  if (kept && old && old != next && old->heap && old->image && old->image->n_rrs > 0) kept(entry, old);      /* 0.8 B3: (before it is retired, and before publish_order is that of the next one) */
  /* B9a: a version with ALIAS RRs appears, changes or goes: the resolver thread looks for the targets again.  Read first: the old version is retired below. */
  bool alias_touch = (next && next->image && (next->image->flags & ZONE_IMAGE_F_ALIAS)) || (old && old->image && (old->image->flags & ZONE_IMAGE_F_ALIAS));
  bool first = atomic_load_explicit(&entry->publish_order, memory_order_relaxed) == 0;
  atomic_store_explicit(&entry->publish_order,
                        atomic_fetch_add_explicit(&g_publish_counter, 1, memory_order_seq_cst) + 1,
                        memory_order_seq_cst);
  atomic_store_explicit(&entry->rolled_back, false, memory_order_release);   /* what is served is not the result of a rollback any more */
  const int zb = zone_resident_class(entry);
  if (next && next->heap && !next->counted) {            /* D1a (8.1): the new version is resident ... */
    next->counted = true;
    zone_bytes_resident_add(zb, (int64_t)next->bytes);
  }
  if (next && next->heap && atomic_load_explicit(&entry->fixed_charged, memory_order_relaxed) == 0) {   /* B1: ... with what the entry costs, once */
    uint32_t fx = zone_entry_fixed_now(entry);
    atomic_store_explicit(&entry->fixed_charged, fx, memory_order_relaxed);
    if (fx) zone_bytes_resident_add(zb, (int64_t)fx);
  }
  if (old != next && old->counted) {                     /* ... and the one it replaced is not (retired, if it is kept) */
    old->counted = false;
    zone_bytes_resident_add(zb, -(int64_t)old->bytes);
  }
  if (keep_prev_secs == 0) (void)zone_prev_drop_locked(entry, false);
  if (old != next && old->heap) {
    if (keep) zone_prev_set_locked(entry, old, epoch, keep_prev_secs > UINT32_MAX ? UINT32_MAX : (uint32_t)keep_prev_secs);
    else zone_version_retire(entry, old, epoch, false);
  }
  if (atomic_load_explicit(&entry->glue_provider, memory_order_relaxed))
    atomic_store_explicit(&g_glue_dirty, true, memory_order_release);   /* a zone that others take glue from changed: the zones that use it are not indexed */
  else if (first)
    zone_glue_note_arrival(zone_vname(entry), entry->domain);            /* a new zone: the tick looks at the zones that can use it (not the whole directory) */
  if (alias_touch)
    alias_notify();
  /* (a new entry of the database is not registered yet: dbreg_commit() says it, if the version is new) */
  if (entry->is_secondary ? atomic_load_explicit(&g_published_secondaries, memory_order_seq_cst) & (entry->source == ZONE_SRC_REPLICA ? ZONE_SAY_REPLICAS : ZONE_SAY_SECONDARIES) : !first || entry->source != ZONE_SRC_DB)
    zone_published_say(zone_vname(entry), entry->domain);
}

void zone_publish(zone_db_entry_t *entry, zone_version_t *next) {
  zone_publish_ex(entry, next, -1);
}

typedef struct {
  zone_db_entry_t *entry;
  view_snapshot_t *view;
  bool held;                   /* 0.7 S3: a zone of the store that is in memory is not kept by the snapshot: the todo holds it (xfr_entry_hold()) until it is done */
} glue_todo_t;

/* ---- the arrivals (0.7 B2): zones that became reachable since the last tick, by name (a stack that the threads that publish push on and the tick takes
 * as a whole, as the retire stack).  More than GLUE_ARRIVALS_MAX in one tick (a reload of many zones, a database batch of tens of thousands) are not
 * listed: the tick walks the directory then, as it always did. ---- */
typedef struct glue_arrival_s {
  struct glue_arrival_s *next;
  char view[KARIDNS_VIEW_NAME_MAX];
  char domain[];
} glue_arrival_t;
#define GLUE_ARRIVALS_MAX 262144       /* (about 30 MB when the thread is that far behind: it works through them in a few tens of milliseconds, an attach burst of 100,000 zones a second never gets near this) */
static _Atomic(glue_arrival_t *) g_glue_arrivals;
static _Atomic uint32_t g_glue_arrival_count;
static _Atomic uint64_t g_glue_walks, g_glue_targeted, g_glue_targeted_zones;

void zone_glue_note_arrival(const char *view, const char *domain) {
  if (!domain) return;
  glue_arrival_t *a = NULL;
  if (atomic_fetch_add_explicit(&g_glue_arrival_count, 1, memory_order_relaxed) < GLUE_ARRIVALS_MAX) a = malloc(sizeof(*a) + strlen(domain) + 1);
  if (!a) {                                         /* the list is full, or no memory: the walk finds it */
    atomic_store_explicit(&g_glue_dirty, true, memory_order_release);
    return;
  }
  snprintf(a->view, sizeof(a->view), "%s", view ? view : "");
  strcpy(a->domain, domain);
  glue_arrival_t *h = atomic_load_explicit(&g_glue_arrivals, memory_order_relaxed);
  do {
    a->next = h;
  } while (!atomic_compare_exchange_weak_explicit(&g_glue_arrivals, &h, a, memory_order_release, memory_order_relaxed));
}

void zone_glue_stats(uint64_t *walks, uint64_t *targeted, uint64_t *targeted_zones) {
  if (walks) *walks = atomic_load_explicit(&g_glue_walks, memory_order_relaxed);
  if (targeted) *targeted = atomic_load_explicit(&g_glue_targeted, memory_order_relaxed);
  if (targeted_zones) *targeted_zones = atomic_load_explicit(&g_glue_targeted_zones, memory_order_relaxed);
}

/* does the version that the zone serves hold a sibling address that is no longer what it was when the glue was looked up (another zone answers for the
 * target now, or the sibling published since)? */
static bool glue_entry_stale(view_snapshot_t *view, zone_db_entry_t *e) {
  zone_version_t *a = atomic_load_explicit(&e->rcu.active, memory_order_acquire);
  zone_glue_t *g = a ? a->glue : NULL;
  if (!g) return false;
  for (int k = 0; k < g->count; k++) {
    zone_db_entry_t *s = find_zone_in_view(view, g->targets[k]);
    if (s && domain_names_match_ci(s->domain, e->domain)) s = NULL;
    if ((s ? s->id : 0) != g->ids[k] || (s && atomic_load_explicit(&s->publish_order, memory_order_seq_cst) > g->built_at)) return true;
  }
  return false;
}

/* the zones whose glue is looked up again; false: no memory (the caller asks for a full walk) */
static bool glue_todo_add(glue_todo_t **todo, size_t *n, size_t *cap, zone_db_entry_t *e, view_snapshot_t *view) {
  if (*n && (*todo)[*n - 1].entry == e) return true;      /* (the zones above two arrivals are often the same) */
  if (*n == *cap) {
    size_t ncap = *cap ? *cap * 2 : 64;
    glue_todo_t *t = realloc(*todo, ncap * sizeof(**todo));
    if (!t) return false;
    *todo = t;
    *cap = ncap;
  }
  (*todo)[*n].entry = e;
  (*todo)[*n].view = view;
  (*todo)[*n].held = false;
  (*n)++;
  return true;
}

/* the same for a zone of the store that is in memory (found in a read section): the entry is held until the todo is done */
static bool glue_todo_add_held(glue_todo_t **todo, size_t *n, size_t *cap, zone_db_entry_t *e, view_snapshot_t *view) {
  const size_t before = *n;
  if (!glue_todo_add(todo, n, cap, e, view)) return false;
  if (*n > before) {
    xfr_entry_hold(e);
    (*todo)[*n - 1].held = true;
  }
  return true;
}

/* The entry of the zone `domain` in a view that is not its owner, when the view shares it from `owner` by in-view (the entry says whose it is: its view_name stays the owner's).  The lookup is the whole one, not
 * the heap directory's alone: a database zone of the zone store that is in memory is not in any directory, and the sharing view reaches it through its ivdb (0.7 S3, review L10: the heap lookup found none of them,
 * and the views that share a stored zone were not told that it had arrived).  NULL: the view does not share it from `owner` (a zone of the same name of its own is its own arrival). */
STATIC_TEST zone_db_entry_t *glue_shared_entry(view_snapshot_t *view, const view_snapshot_t *owner, const char *domain) {
  zone_db_entry_t *se = find_zone_exact_in_view(view, domain);
  return se && strcmp(zone_vname(se), owner->name) == 0 ? se : NULL;
}

/* the walk of the zones of the store that are in memory (attach_walk()): the zones whose glue is stale are collected, held */

typedef struct { zone_db_snapshot_t *snap; glue_todo_t **todo; size_t *n, *cap, n0; burst_yield_t *by; } glue_walk_t;
/* 0.8: beside the queries (dns_long_work.h); at the start, before the thread that calls it is one of those: as every walk */
static void glue_step(burst_yield_t *by) {
  if (t_long_work) long_work_step();
  else burst_yield(by);
}
static bool glue_walk_fn(zdir_elem_t *ael, void *ud) {
  glue_walk_t *w = ud;
  zone_db_entry_t *e = zdir_entry(ael);
  view_snapshot_t *view = e ? snapshot_find_view(w->snap, zone_vname(e)) : NULL;
  glue_step(w->by);
  return !(view && glue_entry_stale(view, e) && !glue_todo_add_held(w->todo, w->n, w->cap, e, view));
}
static void glue_walk_reset(void *ud) {                      /* (the table grew: the walk starts again; what it collected so far is given back) */
  glue_walk_t *w = ud;
  for (size_t i = w->n0; i < *w->n; i++)
    if ((*w->todo)[i].held) xfr_entry_release((*w->todo)[i].entry);
  *w->n = w->n0;
}

/* 兄弟ゾーンが変わった (公開された、追加・削除された) ゾーンの応答の版を上げる。兄弟のアドレスは
 * 応答のたびに兄弟から引くので、データは作り直さない。共有の応答キャッシュに残る古い応答を引かせない
 * ためだけに版を上げ、兄弟の id と調べた時点を記録し直す (メモリは確保しない)。
 * 制御スレッドから (起動時はメインスレッドから)、読み取り区間の外で呼ぶ。glue->ids と
 * glue->built_at を公開後に書くのはこの関数だけ。force でなければ、グルーに関わる公開があったときだけ調べる。
 * 0.7 (B2): a zone that is new (a first publication, a database zone that became reachable) is a name in the list of arrivals, not a reason to walk the
 * directory: the zones that can use it as a sibling are the zones that contain its name, and, through g_glue_filter, the zones with a target outside their
 * apex at that name or below it.  The walk (every zone of every view, as before) stays for what has no name: a zone that left, a zone that others
 * take glue from, force, a list that overflowed, and a name that the filter cannot clear. */
static void glue_refresh_dependents(bool force) {
  bool full = atomic_exchange_explicit(&g_glue_dirty, false, memory_order_acq_rel) || force;
  glue_arrival_t *arr = atomic_exchange_explicit(&g_glue_arrivals, NULL, memory_order_acquire);
  if (arr) atomic_store_explicit(&g_glue_arrival_count, 0, memory_order_relaxed);
  atomic_thread_fence(memory_order_seq_cst);        /* (the arrivals are read before the filter: see zone_glue_track_build()) */
  for (glue_arrival_t *a = arr; a && !full; a = a->next) {
    size_t len = dns_name_len_no_root(a->domain, strlen(a->domain));
    full = len == 0 || glue_filter_has(dns_name_hash_ci(a->domain));
  }
  if (!full && !arr) return;
  zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
  if (!snap) {
    while (arr) {
      glue_arrival_t *n = arr->next;
      free(arr);
      arr = n;
    }
    return;
  }
  glue_todo_t *todo = NULL;
  size_t n = 0, cap = 0;
  bool oom = false;
  if (full) {
    atomic_fetch_add_explicit(&g_glue_walks, 1, memory_order_relaxed);
    burst_yield_t by = BURST_YIELD_INIT;
    for (size_t v = 0; v < snap->view_count && !oom; v++) {
      view_snapshot_t *view = &snap->views[v];
      rcu_aux_read_lock();
      zdir_iter_t zit;
      zdir_iter_init(&zit, view);
      for (zdir_elem_t *zel; (zel = zdir_iter_next(&zit));) {
        zone_db_entry_t *e = zdir_entry(zel);
        if (!e || !view_owns_elem(zel)) continue;   /* a zone shared from another view is looked at in its own view */
        glue_step(&by);
        if (glue_entry_stale(view, e) && !glue_todo_add(&todo, &n, &cap, e, view)) {
          oom = true;
          break;
        }
      }
      rcu_aux_read_unlock();
    }
    if (dbdir() && !oom) {                          /* 0.7 S3: the zones of the store that are in memory are not in the directories */
      rcu_aux_read_lock();
      glue_walk_t gw = { .snap = snap, .todo = &todo, .n = &n, .cap = &cap, .n0 = n, .by = &by };
      if (!attach_walk(glue_walk_fn, glue_walk_reset, &gw)) oom = true;
      rcu_aux_read_unlock();
    }
  } else {
    atomic_fetch_add_explicit(&g_glue_targeted, 1, memory_order_relaxed);
    rcu_aux_read_lock();
    unsigned slice = 0;
    for (glue_arrival_t *a = arr; a && !oom; a = a->next) {
      if (++slice % 256 == 0) {                      /* (an attach burst brings tens of thousands of names: the read section is left now and then, so that it does not hold up the grace period of everything else) */
        rcu_aux_read_unlock();
        rcu_aux_read_lock();
      }
      view_snapshot_t *owner = snapshot_find_view(snap, a->view);
      if (!owner) continue;                          /* (the view is gone: its zones with it) */
      /* The views that have the new zone: the view that holds it, and every view that shares it from there by in-view (an element of its own that holds the owner's
       * entry, or, for a database zone, a name in the view's ivdb that ends in the owner's element: zdir_find_exact() finds both).  The zone's containing zones are in each
       * of them (B2 L2: only the owner's were looked at, and a zone of another view with a target under its own apex at the new zone kept the answers made before the
       * zone was there).  The entry says whose it is: entry->view_name stays the owner's in a view that shares it. */
      for (size_t v = 0; v < snap->view_count && !oom; v++) {
        view_snapshot_t *view = &snap->views[v];
        if (view != owner) {
          if (!glue_shared_entry(view, owner, a->domain)) continue;         /* (not shared from the owner: a zone of the same name of its own is its own arrival) */
        }
        /* the zones that contain the new name: the zone for every parent of it, from the nearest up to the root */
        for (const char *p = a->domain; *p && !oom;) {
          const char *dot = strchr_unescaped(p, '.');
          p = dot ? dot + 1 : p + strlen(p);
          zref_t zr;
          (void)zref_find_suffix(view, *p ? p : ".", &zr);
          zone_db_entry_t *e = zr.entry;
          /* (a containing zone that this view only shares from another is looked at in its own view: its glue is looked up there) */
          if (e && (!zr.el || view_owns_elem(zr.el)) && zr.hview && strcmp(zr.hview, view->name) == 0 && glue_entry_stale(view, e)) {
            if (zr.zid != ZREF_NOZID ? !glue_todo_add_held(&todo, &n, &cap, e, view) : !glue_todo_add(&todo, &n, &cap, e, view)) oom = true;
          }
        }
      }
    }
    rcu_aux_read_unlock();
  }
  while (arr) {
    glue_arrival_t *nx = arr->next;
    free(arr);
    arr = nx;
  }
  if (oom) atomic_store_explicit(&g_glue_dirty, true, memory_order_release); /* 次の周期でやり直す */
  atomic_fetch_add_explicit(&g_glue_targeted_zones, n, memory_order_relaxed);
  for (size_t i = 0; i < n; i++) {
    zone_db_entry_t *e = todo[i].entry;
    /* writer は公開の前に glue を作る。その途中の arena は active ではないが、公開と
     * 入れ違わないように writer_lock の下で active を読み直す */
    pthread_mutex_lock(&e->writer_lock);
    zone_version_t *a = atomic_load_explicit(&e->rcu.active, memory_order_acquire);
    if (a && a->glue) {
      a->glue->built_at = atomic_load_explicit(&g_publish_counter, memory_order_seq_cst);
      rcu_aux_read_lock();
      glue_lookup_siblings(e->domain, todo[i].view, a->glue->targets, a->glue->ids, a->glue->count);
      rcu_aux_read_unlock();
      atomic_store_explicit(&a->generation, zone_data_generation_next(), memory_order_release);
    }
    pthread_mutex_unlock(&e->writer_lock);
    if (todo[i].held) xfr_entry_release(e);
  }
  free(todo);
  release_zone_snapshot(snap);
}

/* The glue of the zones that others take glue from is looked at again by a thread of its own (0.7 store): the control thread answers karictl, and an attach burst brings tens of
 * thousands of names a second, which the targeted look of each costs a few microseconds: with this on the control thread `karictl store` waited seven seconds behind it at a million
 * zones.  The thread looks every GLUE_TICK_MS; the work is the same function, one run at a time (a reload of the configuration calls it from the control thread too). */
static pthread_mutex_t g_glue_run = PTHREAD_MUTEX_INITIALIZER;
void zone_glue_refresh_dependents(bool force) {
  pthread_mutex_lock(&g_glue_run);
  glue_refresh_dependents(force);
  pthread_mutex_unlock(&g_glue_run);
}

#define GLUE_TICK_MS 20
static pthread_t g_glue_tid;
static bool g_glue_started;
static void *glue_thread(void *arg) {
  dns_thread_name("kd-glue");
  long_work_thread();
  (void)arg;
  rcu_aux_thread_pin();
  for (;;) {                                        /* runs until the Backend ends with _exit(); nothing joins or stops it */
    zone_glue_refresh_dependents(false);
    struct timespec ts = { 0, GLUE_TICK_MS * 1000000L };
    nanosleep(&ts, NULL);
  }
  return NULL;
}

bool zone_glue_thread_start(void) {
  if (g_glue_started) return true;
  if (pthread_create(&g_glue_tid, NULL, glue_thread, NULL) != 0) return false;
  g_glue_started = true;
  return true;
}

/* ゾーン外レコードのログ。1回の読み込みで出す行数を制限し、残りは件数だけにする。 */
#define OUT_OF_ZONE_LOG_MAX 10
typedef struct {
  const char *zone;
  size_t logged;
} out_of_zone_log_t;

static void log_out_of_zone_record(const dns_record_t *rec, void *ud) {
  out_of_zone_log_t *l = ud;
  if (l->logged >= OUT_OF_ZONE_LOG_MAX) return;
  l->logged++;
  syslog(LOG_WARNING, "[Zone] zone '%s': ignoring out-of-zone data '%s' %s", l->zone,
         rec->name ? rec->name : "", rec->type ? rec->type : "");
}

/* X-32, S5 B-2: 書けないレコードを 1 件ずつ除き (警告は 1 回に OUT_OF_ZONE_LOG_MAX 行まで、残りは件数)、残りで続ける。
 * ゾーンファイルの読み込みも、AXFR/IXFR で受けたゾーンも、UPDATE を当てたゾーンも同じ扱い (公開するイメージには
 * serialize_dns_record() で書けないレコードを入れられない)。build_zone_index() の前に呼ぶ。除いた件数を返す。 */
size_t zone_drop_unencodable_logged(zone_arena_t *a, const char *zone, const char *from) {
  /* A text record whose RDATA cannot be encoded is refused by the parser (zone_text_rdata_check()), the tinydns parser checks its numeric fields, and an RR of a transfer or an
   * UPDATE is checked on the wire (dns_rdata_structure_check()): no record is known that reaches this guard, so it only counts. */
  size_t bad_count = zone_arena_drop_unencodable(a, NULL, NULL);
  if (bad_count > 0)
    syslog(LOG_WARNING, "[Zone] zone '%s': ignored %zu record(s) that cannot be encoded from %s", zone, bad_count, from);
  return bad_count;
}

/* Does the configuration of the view have a zone of this name: a zone { } block, or a zone it shares with an earlier view (zone { in-view }) */
static bool view_cfg_has(const view_config_t *v, const char *name) {
  return view_find_zone_config(v, name) != NULL || view_find_in_view(v, name) != NULL;
}

/* parse_context_t.zone_exists: name が view (ud) のゾーンの頂点か */
static bool view_has_zone(const void *ud, const char *name) {
  return view_cfg_has((const view_config_t *)ud, name);
}

/* A zone file that was read, and what is left to do to serve it: zone_file_install() */
typedef struct {
  zone_db_entry_t *entry;            /* its writer_lock is held */
  const zone_config_t *zcfg;
  zone_version_t *old, *next;
  bool was_loaded, keep;
  uint32_t serial, refresh, retry, expire;
  int64_t keep_prev;
  int count;
  struct stat st;
  struct timespec t0;
} zone_file_read_t;
static reload_result_t zone_file_read(zone_db_entry_t *entry, zone_config_t *zcfg, zone_file_read_t *out);
static void zone_file_served(const zone_file_read_t *r, uint64_t epoch);

reload_result_t reload_master_zone(zone_db_entry_t *entry, zone_config_t *zcfg) {
  zone_file_read_t r;
  zone_x_t *const x = entry ? zone_x_need(entry) : NULL;
  if (x) atomic_store_explicit(&x->read_hold, true, memory_order_relaxed);
  const reload_result_t rc = zone_file_read(entry, zcfg, &r);
  if (x) atomic_store_explicit(&x->read_hold, false, memory_order_relaxed);
  if (rc != RELOAD_OK) return rc;
  compute_ixfr_diff(entry, r.old, r.next);
  zone_file_served(&r, rcu_writer_publish(&entry->rcu.active, r.next));
  return RELOAD_OK;
}

/* RELOAD_OK: *out has the next version, nobody sees it yet, and the writer_lock of the entry is held.  Else the entry is as it was, and unlocked */
static reload_result_t zone_file_read(zone_db_entry_t *entry, zone_config_t *zcfg, zone_file_read_t *out) {
  if (!entry || !zcfg || !zcfg->file) return RELOAD_ERR_FILE_READ;
  const char *file = zcfg->file;
  struct timespec t0;
  clock_gettime(CLOCK_MONOTONIC, &t0);
  struct stat root_st;
  char *buf = read_entire_file_stat(file, &root_st);
  dev_t root_dev = root_st.st_dev;
  ino_t root_ino = root_st.st_ino;
  if (!buf) {
    syslog(LOG_ERR, "[Zone] (zone.load.read) Failed to read file '%s' for zone '%s'.", file, entry->domain);
    return RELOAD_ERR_FILE_READ;
  }
  pthread_mutex_lock(&entry->writer_lock);     /* (R11: an outbound transfer of the zone goes on with the version it pinned; the reload does not wait for it) */
  zone_version_t *z_active = atomic_load_explicit(&entry->rcu.active, memory_order_acquire);
  /* S5 B-3: the zone is built in a builder of its own (freed on every way out) and published as a new version */
  zone_arena_t z_builder;
  zone_arena_t *z_standby = &z_builder;
  zone_arena_init(z_standby);
  /* R-21: 読み込み済みのゾーンの版が変わったら NOTIFY を送る (起動時の最初の読み込みでは送らない) */
  bool was_loaded = z_active->image && z_active->image->n_rrs > 0;
  uint32_t serial = 0, refresh = 0, retry = 0, expire = 0;

  /* S4: 小さいゾーンに 64 KiB の最初のプールを持たせない。プールの使用量 (レコードのワイヤー形式の
   * 前処理など) はゾーンファイルの 0.6-1.2 倍ほど。足りなければ半分の大きさで足す (arena_alloc) */
  size_t pool_cap = (size_t)root_st.st_size + 256;
  if (pool_cap < 1024) pool_cap = 1024;
  if (pool_cap > 64 * 1024) pool_cap = 64 * 1024;
  z_standby->first_pool_cap = pool_cap;
  char *root_file_path = strdup(file);
  if (!root_file_path || zone_arena_add_file(z_standby, buf, NULL, root_file_path) != 0) {
    free(root_file_path);
    free(buf);
    zone_arena_destroy(z_standby);
    pthread_mutex_unlock(&entry->writer_lock);
    syslog(LOG_ERR, "[Zone] (zone.load.memory) Out of memory reloading zone '%s'", entry->domain);
    return RELOAD_ERR_PARSE;
  }

  char *root_ttl = NULL;
  char *root_ecs_tag = NULL;
  char *root_loc_tag = NULL;
  char *visited_paths[16];
  dev_t visited_devs[16];
  ino_t visited_inos[16];
  
  char abs_file[PATH_MAX];
  if (file[0] != '/' && g_startup_cwd[0] != '\0') {
      snprintf(abs_file, sizeof(abs_file), "%s/%s", g_startup_cwd, file);
  } else {
      snprintf(abs_file, sizeof(abs_file), "%s", file);
  }
  
  char *root_path = strdup(abs_file);

  parse_error_t parse_err = {0};
  parse_context_t ctx = {0};
  ctx.default_origin = entry->domain;
  ctx.base_dir = get_base_dir(root_path);
  if (!ctx.base_dir) {
      syslog(LOG_ERR, "[ZoneLoader] (zone.load.memory) Out of memory allocating base_dir for zone '%s'", entry->domain);
      free(root_path);
      zone_arena_destroy(z_standby);
      pthread_mutex_unlock(&entry->writer_lock);
      return RELOAD_ERR_PARSE;
  }
  ctx.is_standalone_mode = false;
  ctx.load_file_cb = server_load_file_cb;
  ctx.shared_ttl_io = &root_ttl;
  ctx.shared_ecs_tag_io = &root_ecs_tag;
  ctx.shared_loc_tag_io = &root_loc_tag;
  ctx.visited_paths = visited_paths;
  ctx.visited_devs = visited_devs;
  ctx.visited_inos = visited_inos;
  ctx.visited_cap = 16;
  ctx.visited_count = 1;
  ctx.visited_paths[0] = root_path;
  ctx.visited_devs[0] = root_dev;
  ctx.visited_inos[0] = root_ino;
  ctx.err_out = &parse_err;
  ctx.source_mtime = root_st.st_mtime; // X-13: tinydns の SOA serial。パーサはパスを stat しない

  server_config_t *active_cfg = acquire_config_snapshot();
  /* options { directory }: a relative $INCLUDE is read from it, and the tree below it is one of the two ranges an $INCLUDE may lie in
   * (the other is the directory of the zone file).  Both were opened at startup; they are registered as roots so that a directory
   * below them that a reload brings in can still be opened in capability mode. */
  char dir_abs[PATH_MAX];
  if (active_cfg && active_cfg->directory && active_cfg->directory[0]) {
      if (active_cfg->directory[0] != '/' && g_startup_cwd[0] != '\0')
          snprintf(dir_abs, sizeof(dir_abs), "%s/%s", g_startup_cwd, active_cfg->directory);
      else
          snprintf(dir_abs, sizeof(dir_abs), "%s", active_cfg->directory);
      ctx.directory = dir_abs;
      (void)dir_fd_cache_add_root(dir_abs);
  }
  (void)dir_fd_cache_add_root(ctx.base_dir);
  // 親子ゾーンの振り分けに使うのは、このゾーンと同じ view のゾーンだけ (R-26)。
  // 別の view にしか無い子ゾーンの名前で、この view のレコードを落とさない。
  view_config_t *own_view = NULL;
  if (active_cfg) {
      for (view_config_t *v = active_cfg->views; v; v = v->next) {
          if (v->name && strcasecmp(v->name, zone_vname(entry)) == 0) { own_view = v; break; }
      }
  }
  /* view の全ゾーン名の配列をゾーンごとに作ると、読み込み全体がゾーン数の 2 乗になる。
   * tinydns パーサには view の索引を引かせる (O-11 と同じく、view の全ゾーンが対象)。 */
  if (own_view) {
      ctx.zone_exists = view_has_zone;
      ctx.zone_exists_ud = own_view;
  }

  zone_limits_t limits;   /* max-records, max-records-per-type, max-types-per-name, max-zone-ttl (batch 7) */
  zone_limits_effective(active_cfg, zcfg, zone_vname(entry), &limits);
  ctx.max_records = (size_t)limits.max_records;   /* review Z-1: a $GENERATE over it fails while parsing */
  {
      /* check-svcb no: BIND's SVCB rules are left out (BIND 9.20 applies them to a zone file only with check-svcb yes, the default) */
      zone_veff_t veff;
      zone_vopts_effective(active_cfg, zcfg, zone_vname(entry), &veff);
      ctx.no_check_svcb = veff.chk[ZC_SVCB] == CHK_IGNORE;
  }
  int count;
  /* (read_entire_file_stat() refused a file with a NUL byte, so strlen() is the length of the file) */
  if (zext(zcfg)->file_format && strcasecmp(zext(zcfg)->file_format, "tinydns") == 0) {
      count = parse_tinydns_data(buf, strlen(buf), z_standby, &ctx);
  } else {
      count = parse_zone_fast(buf, strlen(buf), z_standby, &ctx);
  }
  release_config_snapshot(active_cfg);
  free((void*)ctx.base_dir);
  free(root_path);

  if (count >= 0 && ctx.no_ttl_count > 0)
      syslog(LOG_WARNING, "[Zone] zone '%s' (%s): %s:%zu: no TTL specified for '%s' (no $TTL, no earlier TTL, no SOA to take one from); "
             "%zu record(s) are served with 3600; BIND rejects such a zone", entry->domain, file,
             ctx.first_no_ttl_file ? ctx.first_no_ttl_file : file, ctx.first_no_ttl_line,
             ctx.first_no_ttl_owner ? ctx.first_no_ttl_owner : "", ctx.no_ttl_count);
  if (count < 0) {
      zone_arena_destroy(z_standby);
      pthread_mutex_unlock(&entry->writer_lock);
      if (parse_err.error_message) {
          syslog(LOG_ERR, "[Zone] (zone.load.parse) Parse error reloading zone '%s' from '%s': %s (%s:%zu, offset=%zu)",
                 entry->domain, file, parse_err.error_message,
                 parse_err.file_path ? parse_err.file_path : file, parse_err.error_line,
                 parse_err.error_offset);
      } else {
          syslog(LOG_ERR, "[Zone] (zone.load.parse) Parse error reloading zone '%s' from '%s'", entry->domain, file);
      }
      return RELOAD_ERR_PARSE;
  }

  // R-27: ゾーン外のデータは読み込まない (BIND と同じく警告して無視する)
  out_of_zone_log_t ooz = { entry->domain, 0 };
  size_t ooz_count = zone_arena_drop_out_of_zone(z_standby, entry->domain, log_out_of_zone_record, &ooz);
  if (ooz_count > 0) {
      syslog(LOG_WARNING, "[Zone] zone '%s': ignored %zu out-of-zone record(s) from '%s'",
             entry->domain, ooz_count, file);
  }
  if (ctx.out_of_zone_count > 0) {
      syslog(LOG_WARNING, "[Zone] zone '%s': ignored %zu tinydns record(s) that belong to no configured zone "
             "in view '%s' (first: '%s') in '%s'", entry->domain, ctx.out_of_zone_count, zone_vname(entry),
             ctx.first_out_of_zone ? ctx.first_out_of_zone : "", file);
  }
  /* X-32: 書けないレコードはその 1 件だけ警告して除く (応答や AXFR で他のレコードを巻き込まない) */
  {
      char from[PATH_MAX + 8];
      snprintf(from, sizeof(from), "'%s'", file);
      zone_drop_unencodable_logged(z_standby, entry->domain, from);
  }

  zone_arena_shrink_records(z_standby);
  if (build_zone_index(z_standby, true) != 0) {
      zone_arena_destroy(z_standby);
      pthread_mutex_unlock(&entry->writer_lock);
      syslog(LOG_ERR, "[Zone] (zone.load.memory) Memory allocation failed while building index after reload for '%s'", entry->domain);
      return RELOAD_ERR_PARSE;
  }
  if (validate_zone_dname(z_standby, &parse_err) < 0) {
      zone_arena_destroy(z_standby);
      pthread_mutex_unlock(&entry->writer_lock);
      syslog(LOG_ERR, "[Zone] (zone.load.parse) DNAME validation error reloading zone '%s' from '%s': %s",
             entry->domain, file, parse_err.error_message);
      return RELOAD_ERR_PARSE;
  }
  if (validate_zone_name_lengths(z_standby, &parse_err) < 0) {
      zone_arena_destroy(z_standby);
      pthread_mutex_unlock(&entry->writer_lock);
      syslog(LOG_ERR, "[Zone] (zone.load.parse) Name length validation error reloading zone '%s' from '%s': %s",
             entry->domain, file, parse_err.error_message);
      return RELOAD_ERR_PARSE;
  }
  /* batch 7: max-records, max-records-per-type, max-types-per-name, max-zone-ttl: a zone that breaks one of them is not loaded, the version in
   * service stays.  BIND 9.20 does the same for all but max-records, which it checks in a transfer and not in a zone file. */
  {
      char lim_err[320];
      if (zone_arena_check_limits(z_standby, &limits, lim_err, sizeof(lim_err)) < 0) {
          zone_arena_destroy(z_standby);
          pthread_mutex_unlock(&entry->writer_lock);
          syslog(LOG_ERR, "[Zone] (zone.load.limit) zone '%s' not loaded from '%s': %s", entry->domain, file, lim_err);
          return RELOAD_ERR_PARSE;
      }
  }
  /* B8t-1: the zone-wide values (serial, refresh, retry, expire) come from the reference SOA (the SOA without location, time stamp
   * or tag if there is one, else the first). All SOA RRs of the zone must have the same serial; a zone that breaks this is not
   * loaded, the version in service stays. */
  bool has_soa = false;
  {
      char soa_err[320];
      if (zone_arena_check_soa_set(z_standby, entry->domain, soa_err, sizeof(soa_err)) < 0) {
          zone_arena_destroy(z_standby);
          pthread_mutex_unlock(&entry->writer_lock);
          syslog(LOG_ERR, "[Zone] (zone.load.parse) zone '%s' not loaded from '%s': %s", entry->domain, file, soa_err);
          return RELOAD_ERR_PARSE;
      }
      const dns_record_t *ref = zone_arena_reference_soa(z_standby, entry->domain);
      if (ref) {
          has_soa = true;
          serial = strtoul(ref->rdata[2], NULL, 10);
          refresh = parse_ttl_value(ref->rdata[3]);
          retry = parse_ttl_value(ref->rdata[4]);
          expire = parse_ttl_value(ref->rdata[5]);
      }
  }
  if (!has_soa) {
      zone_arena_destroy(z_standby);
      pthread_mutex_unlock(&entry->writer_lock);
      syslog(LOG_ERR, "[Zone] (zone.load.parse) Missing SOA reloading zone '%s' from '%s'", entry->domain, file);
      return RELOAD_ERR_MISSING_SOA;
  }
  /* BIND 9.20 zone_postload(): a primary zone whose CDS / CDNSKEY RRset names an algorithm no DNSKEY has, or holds the delete signal with other
   * records, is not loaded (dns_zone_cdscheck(), "CDS/CDNSKEY consistency checks failed"); a secondary's file is not checked, nor is an UPDATE
   * (lib/ns/update.c checks only a zone the server signs itself, which KariDNS never does) */
  if (!entry->is_secondary && !entry->is_catalog_member) {
      char cds_err[400];
      unsigned cds_dep = 0;
      if (zone_arena_check_cds(z_standby, entry->domain, &cds_dep, cds_err, sizeof(cds_err)) != 0) {
          zone_arena_destroy(z_standby);
          pthread_mutex_unlock(&entry->writer_lock);
          syslog(LOG_ERR, "[Zone] (zone.load.parse) zone '%s' not loaded from '%s': %s", entry->domain, file, cds_err);
          return RELOAD_ERR_PARSE;
      }
      if (cds_dep & ZONE_CDS_DEPRECATED_SHA1) syslog(LOG_WARNING, "[Zone] zone '%s': deprecated CDS digest type 1 (SHA-1)", entry->domain);
      if (cds_dep & ZONE_CDS_DEPRECATED_GOST) syslog(LOG_WARNING, "[Zone] zone '%s': deprecated CDS digest type 3 (GOST)", entry->domain);
  }

  /* S5 B-1: 応答を作る側が読むイメージ。公開の直前に 1 回だけ作る (クエリの経路では作らない) */
  char refused[400];
  z_standby->image = zone_image_freeze_why(z_standby, entry->domain, refused, sizeof(refused));
  if (!z_standby->image) {
      zone_arena_destroy(z_standby);
      pthread_mutex_unlock(&entry->writer_lock);
      if (refused[0]) syslog(LOG_ERR, "[Zone] (zone.load.parse) zone '%s' not loaded from '%s': %s", entry->domain, file, refused);
      else syslog(LOG_ERR, "[Zone] (zone.load.memory) Failed to build the zone image after reload for '%s'", entry->domain);
      return RELOAD_ERR_PARSE;
  }

  /* S5 B-2: 公開するのはイメージだけ。レコード・プール・索引・ゾーンファイルの本文はここで解放する。
   * S5 B-3: イメージは新しい版 (zone_version_t) に移る */
  zone_arena_free_builder(z_standby);
  zone_version_t *z_next = zone_version_new(z_standby);
  zone_arena_destroy(z_standby);
  if (!z_next) {
      pthread_mutex_unlock(&entry->writer_lock);
      syslog(LOG_ERR, "[Zone] (zone.load.memory) Out of memory publishing the reloaded zone '%s'", entry->domain);
      return RELOAD_ERR_PARSE;
  }

  // グルーの追跡は他ゾーンの active arena を読むので、読み取り区間で他の writer の再利用から守る
  rcu_aux_read_lock();
  zone_db_snapshot_t *cur_snap = acquire_zone_snapshot();
  server_config_t *active_cfg_prelink = acquire_config_snapshot();
  additional_from_auth_t policy = (zcfg && zext(zcfg)->additional_from_auth_specified)
                                      ? zext(zcfg)->additional_from_auth
                                      : (active_cfg_prelink ? active_cfg_prelink->additional_from_auth : ADDITIONAL_AUTH_YES);
  zone_glue_track_build(z_next, entry->domain, snapshot_find_view(cur_snap, zone_vname(entry)), policy);
  build_zone_response_cache(z_next, active_cfg_prelink, entry);
  /* karictl rollback: the version this reload replaces is kept for rollback-window (not for a catalog zone or a secondary's cache file) */
  zone_veff_t veff;
  zone_vopts_effective(active_cfg_prelink, zcfg, zone_vname(entry), &veff);
  const int64_t keep_prev = (zcfg->is_catalog || entry->is_secondary) ? -1 : (int64_t)veff.rollback_window;
  release_config_snapshot(active_cfg_prelink);
  rcu_aux_read_unlock();
  *out = (zone_file_read_t){ .entry = entry, .zcfg = zcfg, .old = z_active, .next = z_next, .was_loaded = was_loaded, .serial = serial, .refresh = refresh, .retry = retry, .expire = expire,
                             .keep_prev = keep_prev, .count = count, .st = root_st, .t0 = t0,
                             .keep = keep_prev > 0 && z_active->heap && was_loaded && !version_same_image(z_active, z_next) };
  return RELOAD_OK;
}

/* r->next is in place of r->old since `epoch`: the rest, and the lock is given back */
static void zone_file_served(const zone_file_read_t *r, uint64_t epoch) {
  zone_db_entry_t *const entry = r->entry;
  const zone_config_t *const zcfg = r->zcfg;
  const struct stat root_st = r->st;
  const uint32_t old_serial = entry->serial;
  entry->serial = r->serial;
  entry->refresh = r->refresh;
  entry->retry = r->retry;
  entry->expire = r->expire;
  zone_published(entry, r->old, r->next, epoch, r->keep_prev, r->keep);
  /* what skip_unchanged compares with is the mtime and size of the file that was read (root_st, the fstat() of that fd): a stat() of the
   * path now could see a file changed after the read and the change would never be reloaded.  (0 = fstat failed: never skipped.) */
  {
    zone_x_t *lx = zone_x_need(entry);
    if (lx) {
      lx->last_loaded_mtime = root_st.st_mtime;
      lx->last_loaded_size = root_st.st_size;
      lx->last_loaded_mtime_ns = root_st.st_mtim.tv_nsec;
      lx->last_loaded_dev = root_st.st_dev;
      lx->last_loaded_ino = root_st.st_ino;
    }
  }
  if (entry->is_secondary && root_st.st_mtime != 0) {
    atomic_store_explicit(&entry->last_successful_transfer, (time_t)root_st.st_mtime, memory_order_release);
  }
  if (entry->is_secondary) entry->xfr_origin = XFR_ORIGIN_FILE;      /* 0.7: the file's version (D7 compares it with the stored copy; never written to the file) */
  pthread_mutex_unlock(&entry->writer_lock);
  syslog(LOG_INFO, "[Zone] Reload successful for '%s'", entry->domain);
  {
    /* 0.7 M3, debug 1: what was read, how long it took, and whether the secondaries are told (RFC 1996 §4.5) */
    struct timespec t1;
    const struct timespec t0 = r->t0;
    clock_gettime(CLOCK_MONOTONIC, &t1);
    logev_post(LOGC_ZONELOAD, 1, NULL, 0, "[Zone] zone '%s' (view '%s') loaded from '%s' (%s format): %d record(s), serial %u (before: %u), %lld ms; %s", entry->domain,
               zone_vname(entry), zcfg->file, zext(zcfg)->file_format ? zext(zcfg)->file_format : "zone file", r->count, entry->serial,
               old_serial, (long long)((t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000),
               !r->was_loaded ? "first load, no NOTIFY" : entry->is_secondary ? "a secondary's file, no NOTIFY"
               : entry->serial != old_serial ? "the serial changed: NOTIFY" : "same serial: no NOTIFY");
  }
  // RFC 1996 §4.5: プライマリのゾーンが変わったらセカンダリへ通知する
  if (r->was_loaded && !entry->is_secondary && entry->serial != old_serial) notify_request_send(entry);
}

/* ---- karictl rollback <zone> [<view>] [local] ---- */

/* the effective rollback-window of the zone, from the configuration in force (the settings block of a database zone is read inside a read section) */
uint32_t zone_rollback_window(zone_db_entry_t *entry) {
  zone_veff_t v;
  rcu_aux_read_lock();
  server_config_t *cfg = acquire_config_snapshot();
  zone_vopts_effective(cfg, cfg ? zone_entry_config(cfg, entry) : NULL, zone_vname(entry), &v);
  release_config_snapshot(cfg);
  rcu_aux_read_unlock();
  return v.rollback_window;
}

/* Does the image hold DNSSEC data (RRSIG or DNSKEY)?  The server cannot sign: a new serial would leave the SOA with a signature that does not match. */
static bool image_has_dnssec(const zone_image_t *img) {
  if (!img) return false;
  for (uint32_t seq = 0; seq < img->n_rrs; seq++) {
    uint16_t t = zone_image_rr_type(img, zone_image_seq_rr(img, seq));
    if (t == 46 || t == 48) return true;   /* RRSIG (RFC 4034 §3), DNSKEY (§2) */
  }
  return false;
}

/* zonestatus: " rolled back (serial N, from M)" while the served version is the result of a rollback, and " previous version kept (serial S, B bytes, T s left)"
 * while the zone holds a prev; "" when neither.  Reads atomics only (no lock). */
void zone_rollback_status(const zone_db_entry_t *entry, char *out, size_t cap) {
  size_t n = 0;
  out[0] = '\0';
  if (atomic_load_explicit(&entry->rolled_back, memory_order_acquire))
    n += (size_t)snprintf(out, cap, " rolled back (serial %u, from %u)", atomic_load_explicit(&zone_xr(entry)->rb_serial, memory_order_relaxed),
                          atomic_load_explicit(&zone_xr(entry)->rb_from, memory_order_relaxed));
  const zone_x_t *px = zone_xr(entry);
  uint64_t pb = atomic_load_explicit(&px->prev_bytes, memory_order_relaxed);
  if (pb && n < cap) {
    time_t left = atomic_load_explicit(&px->prev_deadline, memory_order_relaxed) - time(NULL);
    (void)snprintf(out + n, cap - n, " previous version kept (serial %u, %llu bytes, %lld s left)", atomic_load_explicit(&px->prev_serial, memory_order_relaxed),
                   (unsigned long long)pb, (long long)(left > 0 ? left : 0));
  }
}

const char *zone_rollback_text(zone_rollback_result_t r) {
  switch (r) {
    case ZRB_OK: return "";
    case ZRB_NO_PREV: return "no previous version: the zone was not reloaded within rollback-window, or it was rolled back already";
    case ZRB_OFF: return "rollback-window is 0 for this zone: no previous version is kept";
    case ZRB_NOT_PRIMARY: return "rollback is for primary zones; a secondary gets its data from the primary";
    case ZRB_SIGNED: return "zone is signed; roll back in the DB and re-sign";
    case ZRB_EVICTED: return "the zone was taken out of memory; nothing to roll back";
    default: return "cannot publish the previous version (see syslog)";
  }
}

zone_rollback_result_t zone_rollback(zone_db_entry_t *entry, bool local, uint32_t *new_serial, uint32_t *from_serial) {
  if (entry->is_secondary || entry->is_catalog_member) return ZRB_NOT_PRIMARY;
  pthread_mutex_lock(&entry->writer_lock);
  if (entry->evicted) {
    pthread_mutex_unlock(&entry->writer_lock);
    return ZRB_EVICTED;
  }
  zone_version_t *p = zone_xr(entry)->prev;
  if (!p) {
    pthread_mutex_unlock(&entry->writer_lock);
    return zone_rollback_window(entry) == 0 ? ZRB_OFF : ZRB_NO_PREV;
  }
  if (!local && image_has_dnssec(p->image)) {
    pthread_mutex_unlock(&entry->writer_lock);
    return ZRB_SIGNED;
  }
  /* the old content is built again from its image (as an UPDATE builds on the active one), and published like any other version */
  zone_arena_t builder;
  zone_arena_init(&builder);
  if (thaw_zone_arena(p, &builder) != 0) {
    zone_arena_destroy(&builder);
    pthread_mutex_unlock(&entry->writer_lock);
    syslog(LOG_ERR, "[Zone] Rollback of zone '%s' aborted: cannot rebuild the previous version from its image", entry->domain);
    return ZRB_FAILED;
  }
  const uint32_t from = entry->serial;
  uint32_t ns = from;
  if (local) {
    ns = version_serial(p);
  } else {
    ns = update_next_serial(from, SUM_INCREMENT, 0);       /* RFC 1982 §3.1: the next serial; 0 is skipped as for an UPDATE */
    if (!set_soa_serial_in_arena(&builder, entry->domain, ns)) {
      zone_arena_destroy(&builder);
      pthread_mutex_unlock(&entry->writer_lock);
      syslog(LOG_ERR, "[Zone] Rollback of zone '%s' aborted: cannot set the serial of the previous version", entry->domain);
      return ZRB_FAILED;
    }
  }
  /* the zone-wide values come with the version (as reload_master_zone() takes them from the SOA) */
  const uint32_t old_refresh = entry->refresh, old_retry = entry->retry, old_expire = entry->expire;
  const dns_record_t *ref = zone_arena_reference_soa(&builder, entry->domain);
  if (!ref || ref->rdata_count < 6) {
    zone_arena_destroy(&builder);
    pthread_mutex_unlock(&entry->writer_lock);
    syslog(LOG_ERR, "[Zone] Rollback of zone '%s' aborted: the previous version has no SOA", entry->domain);
    return ZRB_FAILED;
  }
  entry->serial = ns;
  entry->refresh = parse_ttl_value(ref->rdata[3]);
  entry->retry = parse_ttl_value(ref->rdata[4]);
  entry->expire = parse_ttl_value(ref->rdata[5]);
  /* zone_install_builder() records the difference between the version in service and this one (the secondaries' IXFR) and publishes it; prev is not touched by it */
  int rc = zone_install_builder(entry, &builder, "rollback", false);
  zone_arena_destroy(&builder);
  if (rc != 0) {
    entry->serial = from;
    entry->refresh = old_refresh;
    entry->retry = old_retry;
    entry->expire = old_expire;
    pthread_mutex_unlock(&entry->writer_lock);
    return ZRB_FAILED;
  }
  if (local) ixfr_history_reset(entry);     /* the serial went back: the differences that lead to the old one do not lead here */
  (void)zone_prev_drop_locked(entry, false);   /* consumed: a second rollback is refused (no redo) */
  {
    zone_x_t *rx = zone_x_need(entry);
    if (rx) {
      atomic_store_explicit(&rx->rb_serial, ns, memory_order_relaxed);
      atomic_store_explicit(&rx->rb_from, from, memory_order_relaxed);
    }
  }
  atomic_store_explicit(&entry->rolled_back, true, memory_order_release);
  if (entry->source == ZONE_SRC_DB) atomic_store_explicit(&entry->updated, true, memory_order_release);   /* like an UPDATE: only the memory has it; the cache manager does not take the zone out until the database's data change */
  pthread_mutex_unlock(&entry->writer_lock);
  dbreg_pin_changed(entry);                                   /* (it is pinned now, with the bytes of the version that was rolled back to: the pinned total) */
  if (!local) notify_request_send(entry);
  if (new_serial) *new_serial = ns;
  if (from_serial) *from_serial = from;
  syslog(LOG_NOTICE, "[Zone] Zone '%s' rolled back%s: serial %u (was %u)", entry->domain, local ? " (local, secondaries do not follow)" : "", ns, from);
  return ZRB_OK;
}

/* A reload of a rolled-back file zone whose file is the one that was read (mtime and size of that load) keeps the rolled-back version: reading the file
 * again would bring the data back that was rolled back.  `reload <zone> force` or a changed file reads it. */
bool zone_rollback_keeps_file(const zone_db_entry_t *entry, const char *file) {
  struct stat st;
  if (!atomic_load_explicit(&entry->rolled_back, memory_order_acquire) || !file) return false;
  return stat_via_dir_cache(file, &st) == 0 && zone_file_is_loaded(entry, &st);
}

/* Is st (a stat() of the zone's file now) the file of the last load: the same file (device and inode) with the same size and mtime to the nanosecond?
 * (0.7 review: the seconds and the size alone took a file rewritten in the same second, or another file the configuration names now, for the one read.)
 * Never when the zone was not loaded from a file (or its fstat failed). */
bool zone_file_is_loaded(const zone_db_entry_t *entry, const struct stat *st) {
  const zone_x_t *x = zone_xr(entry);
  return x->last_loaded_mtime != 0 && st->st_mtime == x->last_loaded_mtime && st->st_mtim.tv_nsec == x->last_loaded_mtime_ns &&
         st->st_size == x->last_loaded_size && st->st_dev == x->last_loaded_dev && st->st_ino == x->last_loaded_ino;
}

STATIC_TEST void abort_rebuild_snapshot(zone_db_snapshot_t *new_snap, const char *reason) {
    syslog(LOG_ERR, "[Core] Memory allocation failed during snapshot rebuild (%s), aborting", reason);
    if (new_snap) {
        free_zone_db_snapshot(new_snap);
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
}

/* R-28, RFC 9432 §5.4: カタログメンバーの同一性は (メンバーゾーン名, メンバーノードのラベル) だけで決まる。
 * group (§4.3.2) は設定の選び分けにしか使わないので比較に含めない。ht/chain/hsize は
 * calc_catalog_member_hash() で作ったハッシュ表 (作れなかったときは NULL で線形探索)。 */
int catalog_member_index(const catalog_member_id_t *list, int count, const int *ht, const int *chain,
                                size_t hsize, const char *domain, const char *unique_id) {
    if (ht && chain) {
        size_t idx = calc_catalog_member_hash(domain, unique_id) & (hsize - 1);
        for (int j = ht[idx]; j != -1; j = chain[j]) {
            if (strcasecmp(domain, list[j].domain) == 0 && strcmp(unique_id, list[j].unique_id) == 0) return j;
        }
        return -1;
    }
    for (int j = 0; j < count; j++) {
        if (strcasecmp(domain, list[j].domain) == 0 && strcmp(unique_id, list[j].unique_id) == 0) return j;
    }
    return -1;
}

/* catalog_member_index() 用のハッシュ表を作る。作れなければ *ht / *chain は NULL のまま
 * (catalog_member_index() は線形探索になる)。呼び出し側が free() する。 */
void catalog_member_hash_build(const catalog_member_id_t *list, int count,
                                      int **ht, int **chain, size_t *hsize) {
    *ht = NULL;
    *chain = NULL;
    *hsize = 0;
    if (!list || count <= 0) return;
    size_t p = 256;
    while (p < (size_t)count * 2) p <<= 1;
    int *t = malloc(p * sizeof(int));
    int *c = malloc((size_t)count * sizeof(int));
    if (!t || !c) {
        free(t);
        free(c);
        return;
    }
    for (size_t k = 0; k < p; k++) t[k] = -1;
    for (int j = 0; j < count; j++) {
        size_t idx = calc_catalog_member_hash(list[j].domain, list[j].unique_id) & (p - 1);
        c[j] = t[idx];
        t[idx] = j;
    }
    *ht = t;
    *chain = c;
    *hsize = p;
}

static bool catalog_groups_equal(const catalog_member_id_t *a, const catalog_member_id_t *b) {
    if (a->group_count != b->group_count) return false;
    for (int k = 0; k < a->group_count; k++) {
        if (strcmp(a->groups[k], b->groups[k]) != 0) return false;
    }
    return true;
}

/* メンバーのゾーンエントリの group をその場で置き換える (エントリと転送の状態はそのまま)。
 * entry->groups を読むのは解放だけで、書き手はスナップショットを作り直すこのスレッドだけ。 */
static void catalog_entry_set_groups(zone_db_entry_t *entry, const catalog_member_id_t *m) {
    zone_x_t *ex = zone_x_need(entry);
    if (!ex) return;
    if (ex->groups) {
        for (int g = 0; g < ex->group_count; g++) free(ex->groups[g]);
        free(ex->groups);
        ex->groups = NULL;
    }
    ex->group_count = 0;
    if (m->group_count <= 0) return;
    ex->groups = calloc(m->group_count, sizeof(char *));
    if (!ex->groups) return;
    for (int g = 0; g < m->group_count; g++) {
        ex->groups[g] = strdup(m->groups[g]);
        if (!ex->groups[g]) break;
        ex->group_count = g + 1;
    }
}
/* ------------------------------------------------------------------------------------------------------------- */
/* DB zone registry and view delta (beta design 4.2, 4.4, 4.5; D1a: the registry's elements are the directory's)  */
/* ------------------------------------------------------------------------------------------------------------- */

typedef struct {                        /* an element of the store that a new element of the heap directory replaced (sold_retire_locked()) */
    zdir_elem_t *z;
    uint64_t epoch;                     /* ... of the publication of the new element */
    bool published;                     /* false: it is in g_dbreg_pending; true: in g_sold_waiting, until the readers from before `epoch` are gone */
} dbreg_sold_t;

typedef struct {
    char name[KARIDNS_VIEW_NAME_MAX];
    zdir_elem_t **tab;                  /* hash chains by zdir_name_hash(), nb is a power of two */
    size_t nb, count;
    zdir_elem_t **adds;                 /* elements that should enter the index (ZDIR_F_QUEUED) */
    size_t n_adds, cap_adds;
    zdir_elem_t **removes;              /* elements that left the registry and should leave the index (ZDIR_F_DELETED) */
    size_t n_removes, cap_removes;
    zdir_gent_t *repl;                  /* entries that a new entry replaced (they carry the registry's reference); the element stayed */
    size_t n_repl;
    bool tick_full;                     /* an element of the index that was out of memory got a ticking entry (a primary that became a secondary): the next delta rebuilds the tick list (one in g_dbreg_pending) */
    dbreg_sold_t *sold;                 /* (round 3 review, Low 1) elements of the store that a new element of the heap directory replaced (ZDIR_F_DELETED, out of the registry, still in the attach table): retired after the next publication and its grace period */
    size_t n_sold, cap_sold;
    uint64_t fold[ZCTR_N];              /* 0.7 store S5: the counters of the zones that left memory (fold_entry_locked()) */
    uint64_t fold_zones;
    zdir_t *refd;                       /* without the store: the names of the refused zones that have no version to answer with (refused_note_locked()); view_snapshot_t.refd has references of it */
    bool gone;                          /* with the store: the snapshot has no such view, and its primaries of the heap directory are charged as pinned (pin_charge_heap_view_locked()) */
} dbreg_view_t;

/* a slice of a walk of the registry counts the elements, and eight buckets as one (they are read one after the other): a registry that held millions of zones keeps its table, and a walk that looked for elements went
 * through millions of empty buckets in one hold of the lock */
#define WALK_BUCKET(b) (((b) & 7) == 7)

#define DBREG_QUEUE_KEEP 1024   /* a queue that grew beyond this many slots is given back when it is empty again */

/* all of it is protected by g_zone_db_rebuild_lock */
static dbreg_view_t *g_dbreg_views;
static size_t g_dbreg_nviews, g_dbreg_capviews, g_dbreg_hint;
#ifdef KARIDNS_UNIT_TEST
_Atomic size_t g_dbreg_test_sold_rebuilt;   /* the elements of rv->sold that a full rebuild (not a delta) published the replacement of */
#endif
static _Atomic size_t g_sold_waiting;     /* the elements of every rv->sold that wait for the readers from before their publication only */
static _Atomic size_t g_dbreg_pending;
/* the registry was dropped under the snapshot (dbreg_reset(), unit tests): the next full rebuild must read the registry */
static bool g_dbreg_force_full;

/* D1a step 5 (the cache manager is below): the limit, the admission state, the counters */
static _Atomic uint64_t g_cache_limit;
static _Atomic uint32_t g_victim_freq;      /* the highest frequency among the zones the last round took out: a zone that is loaded with a lower one is not kept */
static _Atomic uint64_t g_gone_queries;       /* D1a step 7: the queries the entries answered that were taken out of memory or replaced by a new version (dbstatus' hit rate adds the entries still in memory) */
static _Atomic uint32_t g_evict_next_hint;  /* some element has ZDIR_F_EVICT_NEXT (a scan will find it) */
static _Atomic uint64_t g_next_flags;       /* how many times an element was marked evict-next (a cycle of the manager that saw none since it began may drop the hint) */
/* 0.7 store S5: the marked zones of the store are on a small ring (the lock is held); a zone that does not fit is found by the samples */
#define CACHE_ENEXT_MAX 256
static uint32_t g_enext[CACHE_ENEXT_MAX];
static size_t g_enext_n;
static uint64_t g_stored_pinned;                /* with the store: the bytes of the pinned primaries, its own and those of the heap directory (z->pin_charge); the registry lock */
static size_t g_heap_loose;                     /* with the store: the primaries of the heap directory that have data in memory and may leave it (z->loose); the registry lock */
static _Atomic uint64_t g_cache_pinned_bytes;   /* the pinned bytes the hard line and the statistics read: g_stored_pinned with the store, the walk's sum of a cycle without it */
static void cache_note_next(const dbreg_zone_t *z) {
    atomic_store_explicit(&g_evict_next_hint, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_next_flags, 1, memory_order_relaxed);
    if (z && (z->kind & ZDIR_K_STORED) && g_enext_n < CACHE_ENEXT_MAX) {
        for (size_t i = 0; i < g_enext_n; i++)
            if (g_enext[i] == z->zid) return;
        g_enext[g_enext_n++] = z->zid;
    }
}
static _Atomic uint64_t g_cache_rounds, g_cache_cold, g_cache_marked, g_cache_misses, g_xfr_marked;
static _Atomic uint64_t g_xfr_count[4];
/* D1a step 7: NOTIFY of zones whose data is out of memory (design 7).  The ingest thread queues (view, zone) under g_zone_db_rebuild_lock; the control thread,
 * which owns the table of NOTIFYs awaiting an answer, takes them: a ring with one consumer.  A full ring does not lose the request: the element gets
 * ZDIR_F_NOTIFY_DEFER and the control thread's sweep (dbreg_notify_sweep()) queues it when there is room again, so a bulk change of more zones than the ring
 * holds is notified in full, a slice at a time. */
#define NRN_RING 1024
static struct { char view[KARIDNS_VIEW_NAME_MAX]; char zone[256]; } g_nrn[NRN_RING];
static _Atomic uint32_t g_nrn_head, g_nrn_tail;
static _Atomic uint64_t g_nrn_queued, g_nrn_dropped;
static _Atomic bool g_nrn_overflow;          /* some element has ZDIR_F_NOTIFY_DEFER (a sweep will find it) */
static bool nrn_room(void) { return atomic_load_explicit(&g_nrn_head, memory_order_relaxed) - atomic_load_explicit(&g_nrn_tail, memory_order_acquire) < NRN_RING; }
/* Queue (view, zone) for the control thread; the lock is held.  true: queued, the element's marks (DUE, DEFER) are gone.  false: no room (or a name that does not
 * fit, which no zone has): the element is marked DEFER and the sweep takes it up. */
static bool nrn_queue_locked(dbreg_zone_t *z, const char *view) {
    uint32_t head = atomic_load_explicit(&g_nrn_head, memory_order_relaxed);
    if (!nrn_room() || strlen(view) >= sizeof(g_nrn[0].view) || strlen(z->name) >= sizeof(g_nrn[0].zone)) {
        atomic_fetch_add_explicit(&g_nrn_dropped, 1, memory_order_relaxed);
        z->flags = (uint16_t)((z->flags & ~ZDIR_F_NOTIFY_DUE) | ZDIR_F_NOTIFY_DEFER);
        atomic_store_explicit(&g_nrn_overflow, true, memory_order_relaxed);
        return false;
    }
    strcpy(g_nrn[head % NRN_RING].view, view);
    strcpy(g_nrn[head % NRN_RING].zone, z->name);
    atomic_store_explicit(&g_nrn_head, head + 1, memory_order_release);
    atomic_fetch_add_explicit(&g_nrn_queued, 1, memory_order_relaxed);
    z->flags &= (uint16_t)~(ZDIR_F_NOTIFY_DUE | ZDIR_F_NOTIFY_DEFER);
    return true;
}
/* Is a NOTIFY for the zone waiting in the ring?  (The lock is held; the ring is empty almost always.)  The cache manager does not take such a zone out of
 * memory: the apex that an eviction makes from the image has no addresses of NS hosts outside the zone. */
static bool nrn_pending_locked(const char *view, const char *zone) {
    uint32_t tail = atomic_load_explicit(&g_nrn_tail, memory_order_acquire), head = atomic_load_explicit(&g_nrn_head, memory_order_relaxed);
    for (uint32_t k = tail; k != head; k++)
        if (strcmp(g_nrn[k % NRN_RING].zone, zone) == 0 && strcmp(g_nrn[k % NRN_RING].view, view) == 0) return true;
    return false;
}
/* The next zone of the ring; it stays there (and in memory: nrn_pending_locked()) until dbreg_notify_pop(), which comes after its NOTIFY was sent */
bool dbreg_notify_peek(char *view, size_t vcap, char *zone, size_t zcap) {
    const uint32_t tail = atomic_load_explicit(&g_nrn_tail, memory_order_relaxed);
    if (tail == atomic_load_explicit(&g_nrn_head, memory_order_acquire)) return false;
    snprintf(view, vcap, "%s", g_nrn[tail % NRN_RING].view);
    snprintf(zone, zcap, "%s", g_nrn[tail % NRN_RING].zone);
    return true;
}
bool dbreg_notify_pop(char *view, size_t vcap, char *zone, size_t zcap) {
    if (!dbreg_notify_peek(view, vcap, zone, zcap)) return false;
    atomic_store_explicit(&g_nrn_tail, atomic_load_explicit(&g_nrn_tail, memory_order_relaxed) + 1, memory_order_release);
    return true;
}
/* The control thread, every tick: queue the zones that could not be queued when their serial changed (ZDIR_F_NOTIFY_DEFER), as many as the ring has room for.  The
 * registry is walked in slices (the lock is not held for a whole pass of a million zones) from where the last call stopped; it is done with a pass that saw no
 * deferred zone and no new overflow.  Rate-limited by the ring (a tick takes 256 out) and by the slice. */
#define NRN_SWEEP_SLICE 20000
void dbreg_notify_sweep(void) {
    static size_t sv, sb;                                  /* the cursor (the control thread alone) */
    static bool seen;                                      /* a deferred zone was seen in this pass */
    static uint64_t drops0;                                /* the number of overflows when the pass began */
    if (!atomic_load_explicit(&g_nrn_overflow, memory_order_relaxed)) return;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    if (sv == 0 && sb == 0) {
        seen = false;
        drops0 = atomic_load_explicit(&g_nrn_dropped, memory_order_relaxed);
    }
    size_t visited = 0;
    bool stalled = false;
    while (visited < NRN_SWEEP_SLICE && !stalled) {
        if (sv >= g_dbreg_nviews) {                        /* the end of a pass */
            if (!seen && atomic_load_explicit(&g_nrn_dropped, memory_order_relaxed) == drops0) atomic_store_explicit(&g_nrn_overflow, false, memory_order_relaxed);
            sv = sb = 0;
            break;
        }
        dbreg_view_t *rv = &g_dbreg_views[sv];
        if (sb >= rv->nb) {
            sv++;
            sb = 0;
            continue;
        }
        for (dbreg_zone_t *z = rv->tab[sb]; z; z = z->next) {
            visited++;
            if (!(z->flags & ZDIR_F_NOTIFY_DEFER) || (z->flags & ZDIR_F_DELETED)) continue;
            seen = true;
            if (!nrn_room()) {                             /* the ring is full again: the rest waits for the next tick */
                stalled = true;
                break;
            }
            (void)nrn_queue_locked(z, rv->name);
        }
        if (!stalled) {
            visited += WALK_BUCKET(sb);
            sb++;
        }
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
}
void dbreg_notify_stats(uint64_t *queued, uint64_t *dropped) {
    *queued = atomic_load_explicit(&g_nrn_queued, memory_order_relaxed);
    *dropped = atomic_load_explicit(&g_nrn_dropped, memory_order_relaxed);
}

#ifdef KARIDNS_UNIT_TEST
/* a zone in the ring, whether or not it is in memory */
void dbreg_test_notify_ring_put(const char *view, const char *zone) {
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    const uint32_t head = atomic_load_explicit(&g_nrn_head, memory_order_relaxed);
    if (nrn_room()) {
        snprintf(g_nrn[head % NRN_RING].view, sizeof(g_nrn[0].view), "%s", view);
        snprintf(g_nrn[head % NRN_RING].zone, sizeof(g_nrn[0].zone), "%s", zone);
        atomic_store_explicit(&g_nrn_head, head + 1, memory_order_release);
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
}
#endif

/* notify-delay of the zones that are not in memory.  The time before which the next NOTIFYs of a zone are not sent, and the request that waits for it, are fields of its entry
 * (zone_x_t.notify_next, notify_now), and memory-limit may take the entry at any time: what has to outlive it goes in here when the entry leaves (notify_leaves_locked()) and when a NOTIFY was sent
 * for a zone that is not in memory (dbreg_notify_sent()).  Never a reason to keep a zone in memory for longer than a tick, nor to bring one in: the apex of the version that leaves (the NS hosts and their
 * glue, some hundred octets) and the zone's settings go with a NOTIFY that waits, and it is sent from them.  They are those of the version that is served: a zone that changes comes into memory with its new
 * version (or as a summary with its apex).
 *
 * A request is in one place, the mark of the entry or the table, and moves from one to the other under g_nlater_lock only (notify_leaves_locked(), dbreg_notify_claim()): neither a tick nor an eviction can find
 * it gone.  The lock is a leaf that the workers never take: the threads that take zones out of memory and the control thread do.
 *
 * The table has a fixed size.  NLATER_WAIT NOTIFYs may wait in it; one more, and the one whose time comes first is sent at the next tick (early: it has its apex and settings, and 1024 more places hold such ones until then).  A time
 * that no NOTIFY waits for gives its place when there is no other.  No place at all: the zones of the store have a bit each (g_owed: the NOTIFY is owed, by zone id), and the next attach of the zone from the
 * store puts it into the table when that has room again (the control thread asks for the attach: control_notify_owed()); an element of the heap directory has ZDIR_F_NOTIFY_DEFER.  So what waits is one thing a
 * zone, however often it changes and however long notify-rate holds it back. */
#define NLATER_WAIT 2048
#define NLATER_MAX (NLATER_WAIT + 1024)
#define NLATER_HASH 1024
typedef struct {                              /* (small: the table is looked through for a place, and for the ones that are due) */
    time_t at;
    uint32_t hash;
    int16_t next;                             /* the chain of the bucket, index + 1 (0: the end) */
    int16_t rnext, rprev;                     /* the list of the NOTIFYs that are ready, the same way */
    bool used, send, early, ready;            /* send: a NOTIFY waits for the time; early: it is sent at the next tick, whatever the time says; ready: early, or its time has come */
} nlater_t;
typedef struct {
    zdir_apex_t *apex;                        /* with send: the apex of the version that left memory (NULL: the zone is in memory, or `karictl notify` of one that was not: it is looked up by its name) ... */
    zone_ext_shared_t *sh;                    /* ... and its settings (a reference; NULL: none) */
    char view[KARIDNS_VIEW_NAME_MAX];
    char zone[256];
} nlater_what_t;
static pthread_mutex_t g_nlater_lock = PTHREAD_MUTEX_INITIALIZER;
static nlater_t g_nlater[NLATER_MAX];
static nlater_what_t g_nlater_x[NLATER_MAX];
static int16_t g_nlater_first, g_nlater_last;  /* the list of the ready ones, in the order in which they became so (index + 1) */
static time_t g_nlater_looked;                /* the second up to which the table was looked through for NOTIFYs whose time has come */
static int16_t g_nlater_tab[NLATER_HASH];
static int g_nlater_waits;                    /* the places with send and not early */
static _Atomic uint32_t g_nlater_n;           /* (read without the lock: 0, nothing to look for) */
static _Atomic int64_t g_nlater_said_ms;
#ifdef KARIDNS_UNIT_TEST
_Atomic int dbreg_test_notify_noapex;         /* the next this many apexes of zones that leave cannot be made */
#endif

/* the owed NOTIFYs (g_nlater_lock) */
static uint64_t *g_owed;
static uint32_t g_owed_cap;                   /* zone ids */
static _Atomic uint32_t g_owed_n;
static bool owed_set(uint32_t zid) {
    if (zid == ZREF_NOZID) return false;
    if (zid >= g_owed_cap) {
        const uint64_t want = ((uint64_t)zid / 65536 + 1) * 65536 * 2;
        const uint32_t nc = want > UINT32_MAX - 63 ? (UINT32_MAX & ~63u) : (uint32_t)want;
        if (zid >= nc) return false;
        uint64_t *const n = realloc(g_owed, (size_t)nc / 8);
        if (!n) return false;
        memset((char *)n + g_owed_cap / 8, 0, (size_t)(nc - g_owed_cap) / 8);
        g_owed = n;
        g_owed_cap = nc;
    }
    if (!(g_owed[zid / 64] >> (zid % 64) & 1)) {
        g_owed[zid / 64] |= (uint64_t)1 << (zid % 64);
        atomic_fetch_add_explicit(&g_owed_n, 1, memory_order_relaxed);
    }
    return true;
}
static bool owed_take(uint32_t zid) {
    if (zid >= g_owed_cap || !(g_owed[zid / 64] >> (zid % 64) & 1)) return false;
    g_owed[zid / 64] &= ~((uint64_t)1 << (zid % 64));
    atomic_fetch_sub_explicit(&g_owed_n, 1, memory_order_relaxed);
    return true;
}
bool dbreg_notify_owed_next(uint32_t *cursor, uint32_t *zid, char *view, size_t vcap, char *zone, size_t zcap) {
    const dbdir_ops_t *ops = dbdir();
    if (!ops || !ops->zid_name || atomic_load_explicit(&g_owed_n, memory_order_relaxed) == 0) return false;
    for (;;) {
        bool found = false;
        pthread_mutex_lock(&g_nlater_lock);
        for (uint32_t w = *cursor / 64; w < g_owed_cap / 64 && !found; w++) {
            uint64_t b = g_owed[w];
            if (w == *cursor / 64) b &= ~(uint64_t)0 << (*cursor % 64);
            if (!b) continue;
            *zid = w * 64 + (uint32_t)__builtin_ctzll(b);
            found = true;
        }
        pthread_mutex_unlock(&g_nlater_lock);
        if (!found) return false;
        *cursor = *zid + 1;
        if (ops->zid_name(*zid, view, vcap, zone, zcap)) return true;
        dbreg_notify_owed_done(*zid);                      /* (the zone is gone) */
    }
}
void dbreg_notify_owed_done(uint32_t zid) {
    pthread_mutex_lock(&g_nlater_lock);
    (void)owed_take(zid);
    pthread_mutex_unlock(&g_nlater_lock);
}
#ifdef KARIDNS_UNIT_TEST
void dbreg_test_notify_owe(uint32_t zid) {
    pthread_mutex_lock(&g_nlater_lock);
    (void)owed_set(zid);
    pthread_mutex_unlock(&g_nlater_lock);
}
#endif
uint32_t dbreg_notify_owed(void) { return atomic_load_explicit(&g_owed_n, memory_order_relaxed); }

/* no place is left: nothing waits for a zone to stay in memory until its NOTIFY has moved on (dbreg_evict_locked()) */
static bool nlater_is_full(void) { return atomic_load_explicit(&g_nlater_n, memory_order_relaxed) >= NLATER_MAX; }
static int nlater_find(const char *view, const char *zone, uint32_t h) {
    for (int i = g_nlater_tab[h % NLATER_HASH]; i; i = g_nlater[i - 1].next) {
        const nlater_t *const w = &g_nlater[i - 1];
        if (w->hash == h && domain_names_match_ci(g_nlater_x[i - 1].zone, zone) && strcasecmp(g_nlater_x[i - 1].view, view) == 0) return i - 1;
    }
    return -1;
}
static void nlater_what(int i, zdir_apex_t *ap, zone_ext_shared_t *sh) {       /* (what the place had goes) */
    free(g_nlater_x[i].apex);
    zone_ext_shared_unref(g_nlater_x[i].sh);
    g_nlater_x[i].apex = ap;
    g_nlater_x[i].sh = sh;
}
static void nlater_ready(int i) {
    if (g_nlater[i].ready) return;
    g_nlater[i].ready = true;
    g_nlater[i].rnext = 0;
    g_nlater[i].rprev = g_nlater_last;
    if (g_nlater_last) g_nlater[g_nlater_last - 1].rnext = (int16_t)(i + 1);
    else g_nlater_first = (int16_t)(i + 1);
    g_nlater_last = (int16_t)(i + 1);
}
static void nlater_unready(int i) {
    nlater_t *const w = &g_nlater[i];
    if (!w->ready) return;
    w->ready = false;
    if (w->rprev) g_nlater[w->rprev - 1].rnext = w->rnext;
    else g_nlater_first = w->rnext;
    if (w->rnext) g_nlater[w->rnext - 1].rprev = w->rprev;
    else g_nlater_last = w->rprev;
}
static void nlater_free(int i) {
    nlater_unready(i);
    int16_t *p = &g_nlater_tab[g_nlater[i].hash % NLATER_HASH];
    while (*p != i + 1) p = &g_nlater[*p - 1].next;
    *p = g_nlater[i].next;
    if (g_nlater[i].send && !g_nlater[i].early) g_nlater_waits--;
    g_nlater[i].used = g_nlater[i].send = g_nlater[i].early = false;
    nlater_what(i, NULL, NULL);
    atomic_fetch_sub_explicit(&g_nlater_n, 1, memory_order_relaxed);
}
/* one more NOTIFY waits, in the place i: when they are too many the one that is due first goes early (not i: its zone may have changed this moment) */
static void nlater_wait(int i) {
    if (g_nlater[i].send) return;
    g_nlater[i].send = true;
    if (g_nlater[i].at <= g_nlater_looked || g_nlater[i].at <= time(NULL)) nlater_ready(i);      /* (else the look of the second in which its time comes finds it) */
    if (++g_nlater_waits <= NLATER_WAIT) return;
    int first = -1;
    for (int k = 0; k < NLATER_MAX; k++)
        if (k != i && g_nlater[k].send && !g_nlater[k].early && (first < 0 || g_nlater[k].at < g_nlater[first].at)) first = k;
    g_nlater[first].early = true;
    nlater_ready(first);
    g_nlater_waits--;
    if (dns_said_once_per(&g_nlater_said_ms, dns_mono_ms(), 60000))
        syslog(LOG_WARNING, "[Notify] more than %d NOTIFYs wait for the end of notify-delay: the ones that are due first are sent before it", NLATER_WAIT);
}
/* The place of the zone, a new one when it has none; the lock is held.  -1: a NOTIFY in every place (or a name that does not fit, which no zone has).  Then ap and sh are the caller's still, else the table's */
static int nlater_put(const char *view, const char *zone, time_t at, zdir_apex_t *ap, zone_ext_shared_t *sh) {
    static int hint;
    const uint32_t h = zdir_name_hash(zone);
    if (strlen(view) >= sizeof(g_nlater_x[0].view) || strlen(zone) >= sizeof(g_nlater_x[0].zone)) return -1;
    int i = nlater_find(view, zone, h);
    if (i >= 0) {
        if (at > g_nlater[i].at) g_nlater[i].at = at;
        if (ap || !g_nlater[i].send) nlater_what(i, ap, sh);         /* (a NOTIFY that waits keeps what it is sent from) */
        return i;
    }
    int idle = -1;                                         /* the time that ends first, of those that no NOTIFY waits for */
    for (int n = 0; n < NLATER_MAX && i < 0; n++) {
        const int k = (hint + n) % NLATER_MAX;
        if (!g_nlater[k].used) i = k;
        else if (!g_nlater[k].send && (idle < 0 || g_nlater[k].at < g_nlater[idle].at)) idle = k;
    }
    if (i < 0 && idle >= 0) {
        nlater_free(idle);
        i = idle;
    }
    if (i < 0) return -1;
    nlater_t *const w = &g_nlater[i];
    hint = (i + 1) % NLATER_MAX;
    w->hash = h;
    w->used = true;
    w->at = at;
    nlater_what(i, ap, sh);
    strcpy(g_nlater_x[i].view, view);
    strcpy(g_nlater_x[i].zone, zone);
    w->next = g_nlater_tab[h % NLATER_HASH];
    g_nlater_tab[h % NLATER_HASH] = (int16_t)(i + 1);
    atomic_fetch_add_explicit(&g_nlater_n, 1, memory_order_relaxed);
    return i;
}
bool dbreg_notify_later(zone_db_entry_t *e, const char *view, const char *zone) {
    bool ok = true;
    pthread_mutex_lock(&g_nlater_lock);
    if (!(e && zone_xr(e)->notify_left)) {                 /* (it has left memory with its request: the table has that) */
        const time_t at = e ? atomic_load_explicit(&zone_xr(e)->notify_next, memory_order_relaxed) : 0;
        int i = nlater_find(view, zone, zdir_name_hash(zone));
        /* (a zone in memory can wait for the end of its notify-delay with a mark: it does not push another one out before its time) */
        if (e && at > time(NULL) && g_nlater_waits >= NLATER_WAIT && !(i >= 0 && g_nlater[i].send)) i = -1;
        else i = nlater_put(view, zone, at, NULL, NULL);
        if (i >= 0) nlater_wait(i);
        ok = i >= 0;
        if (ok && e) atomic_store_explicit(&e->notify_now, false, memory_order_release);
    }
    pthread_mutex_unlock(&g_nlater_lock);
    return ok;
}
int dbreg_notify_places(void) {
    pthread_mutex_lock(&g_nlater_lock);
    const int n = NLATER_WAIT - g_nlater_waits;
    pthread_mutex_unlock(&g_nlater_lock);
    return n > 0 ? n : 0;
}
bool dbreg_notify_pull(const char *view, const char *zone, time_t now, zdir_apex_t **ap, zone_ext_shared_t **sh) {
    *ap = NULL;
    *sh = NULL;
    if (atomic_load_explicit(&g_nlater_n, memory_order_relaxed) == 0) return false;
    pthread_mutex_lock(&g_nlater_lock);
    const int i = nlater_find(view, zone, zdir_name_hash(zone));
    const bool ok = i >= 0 && g_nlater[i].send && (g_nlater[i].early || g_nlater[i].at <= now);
    if (ok) {
        *ap = g_nlater_x[i].apex;
        *sh = g_nlater_x[i].sh;
        g_nlater_x[i].apex = NULL;
        g_nlater_x[i].sh = NULL;
        nlater_free(i);
    }
    pthread_mutex_unlock(&g_nlater_lock);
    return ok;
}
uint32_t dbreg_notify_backlog(void) {
    pthread_mutex_lock(&g_nlater_lock);
    uint32_t n = 0;
    for (int i = 0; i < NLATER_MAX; i++) n += g_nlater[i].send;
    pthread_mutex_unlock(&g_nlater_lock);
    return n + dbreg_notify_owed();
}
void dbreg_notify_sent(const char *view, const char *zone, time_t until) {
    pthread_mutex_lock(&g_nlater_lock);
    (void)nlater_put(view, zone, until, NULL, NULL);       /* (no place: the next NOTIFY of the zone may come early) */
    pthread_mutex_unlock(&g_nlater_lock);
}
bool dbreg_notify_hold(const char *view, const char *zone, time_t now) {
    if (atomic_load_explicit(&g_nlater_n, memory_order_relaxed) == 0) return false;
    pthread_mutex_lock(&g_nlater_lock);
    const int i = nlater_find(view, zone, zdir_name_hash(zone));
    const bool hold = i >= 0 && (g_nlater[i].send || g_nlater[i].at > now);
    if (hold) nlater_wait(i);
    else if (i >= 0) nlater_free(i);
    pthread_mutex_unlock(&g_nlater_lock);
    return hold;
}
/* The control thread: is a NOTIFY of the zone in memory to be sent now?  request: one is asked for here (a zone that comes out of a queue), else the entry's mark says so.  What the table knows of the zone comes
 * back to the entry: the time, and a NOTIFY that waits there becomes the mark's.  An entry that has left memory meanwhile has no mark any more (the table has its request), and one that is asked for here is sent. */
dbreg_notify_claim_t dbreg_notify_claim(zone_db_entry_t *e, time_t now, bool request) {
    const bool db = e->source == ZONE_SRC_DB && atomic_load_explicit(&g_nlater_n, memory_order_relaxed) != 0;
    zone_x_t *const x = db ? zone_x_need(e) : NULL;
    dbreg_notify_claim_t r = DBREG_NOTIFY_NONE;
    pthread_mutex_lock(&g_nlater_lock);
    if (zone_xr(e)->notify_left) {
        r = request ? DBREG_NOTIFY_SEND : DBREG_NOTIFY_NONE;
    } else if (request || atomic_load_explicit(&e->notify_now, memory_order_acquire)) {
        const int i = db ? nlater_find(zone_vname(e), e->domain, zdir_name_hash(e->domain)) : -1;
        if (i >= 0) {
            if (x && !g_nlater[i].early && g_nlater[i].at > atomic_load_explicit(&x->notify_next, memory_order_relaxed)) atomic_store_explicit(&x->notify_next, g_nlater[i].at, memory_order_relaxed);
            nlater_free(i);
        }
        r = now < atomic_load_explicit(&zone_xr(e)->notify_next, memory_order_relaxed) ? DBREG_NOTIFY_WAIT : DBREG_NOTIFY_SEND;
        atomic_store_explicit(&e->notify_now, r == DBREG_NOTIFY_WAIT, memory_order_release);
    }
    pthread_mutex_unlock(&g_nlater_lock);
    return r;
}
bool dbreg_notify_due(time_t now, char *view, size_t vcap, char *zone, size_t zcap, zdir_apex_t **ap, zone_ext_shared_t **sh) {
    *ap = NULL;
    *sh = NULL;
    if (atomic_load_explicit(&g_nlater_n, memory_order_relaxed) == 0) return false;
    bool found = false;
    pthread_mutex_lock(&g_nlater_lock);
    if (now != g_nlater_looked) {                          /* (once a second: this is asked for at each wake of the control thread) */
        g_nlater_looked = now;
        for (int i = 0; i < NLATER_MAX; i++) {
            if (!g_nlater[i].used || g_nlater[i].at > now) continue;
            if (g_nlater[i].send) nlater_ready(i);
            else nlater_free(i);
        }
    }
    while (!found && g_nlater_first) {
        const int i = g_nlater_first - 1;
        if (g_nlater[i].at > now && !g_nlater[i].early) {  /* (a NOTIFY was sent since: notify-delay begins anew) */
            nlater_unready(i);
            continue;
        }
        snprintf(view, vcap, "%s", g_nlater_x[i].view);
        snprintf(zone, zcap, "%s", g_nlater_x[i].zone);
        *ap = g_nlater_x[i].apex;
        *sh = g_nlater_x[i].sh;
        g_nlater_x[i].apex = NULL;
        g_nlater_x[i].sh = NULL;
        nlater_free(i);
        found = true;
    }
    pthread_mutex_unlock(&g_nlater_lock);
    return found;
}

static _Atomic uint64_t g_cache_peak;       /* the most the database zones held (resident + retired + previous) when a zone was installed or a round ran, with a limit set */
static void cache_peak_note(void);

static dbreg_view_t *dbreg_view_get(const char *name, bool create) {
    size_t n = g_dbreg_nviews;
    if (n && g_dbreg_hint < n && strcasecmp(g_dbreg_views[g_dbreg_hint].name, name) == 0)
        return &g_dbreg_views[g_dbreg_hint];
    for (size_t i = 0; i < n; i++) {
        if (strcasecmp(g_dbreg_views[i].name, name) == 0) {
            g_dbreg_hint = i;
            return &g_dbreg_views[i];
        }
    }
    if (!create) return NULL;
    if (n == g_dbreg_capviews) {
        size_t nc = n ? n * 2 : 4;
        dbreg_view_t *nv = realloc(g_dbreg_views, nc * sizeof(*nv));
        if (!nv) return NULL;
        g_dbreg_views = nv;
        g_dbreg_capviews = nc;
    }
    dbreg_view_t *v = &g_dbreg_views[n];
    memset(v, 0, sizeof(*v));
    snprintf(v->name, sizeof(v->name), "%s", name);
    g_dbreg_nviews = n + 1;
    g_dbreg_hint = n;
    return v;
}

static dbreg_zone_t *dbreg_find(const dbreg_view_t *rv, const char *name, uint32_t h) {
    if (!rv->nb) return NULL;
    for (dbreg_zone_t *z = rv->tab[h & (rv->nb - 1)]; z; z = z->next) {
        if (z->hash == h && domain_names_match_ci(z->name, name)) return z;
    }
    return NULL;
}

/* ---- 0.8, without the store: the zones that were refused and have no version to answer with ----
 * With the store the record says it (STORE_F_REJECTED_NEW and no image).  Without it nobody but the registry knew the zone, which has its name in no index: the queries got REFUSED, or the answer of a zone above it.  The
 * names are in a directory of their own beside that of the view, so that whoever else has the name (a zone of karidns.conf, a member of a catalog, a zone of a feed) answers before it, and nothing that walks or counts
 * the zones of a view meets them.  A name goes as soon as a version is registered, or the zone leaves the registry. */
static uint32_t g_refused_offer;            /* (the registry lock) dbreg_refused_offer(); a name keeps the one it was refused in last, in t_load */
static void refused_drop_locked(dbreg_view_t *rv, const char *name) {
    zdir_elem_t *const e = rv->refd ? zdir_lookup(rv->refd, name) : NULL;
    if (!e || !zdir_remove(rv->refd, e)) return;
    garb_elem(&g_garb, e);
    atomic_fetch_sub_explicit(&g_refused_n, 1, memory_order_relaxed);
}
/* the zone of the registry has a version again (in memory or not) */
static bool refused_over(const dbreg_zone_t *z) { return zdir_entry(z) || z->last_result == DBREG_APPLIED; }      /* (not by the state: a refused zone that is being read again is refused still) */
/* the names of zones that have a version again and were waiting for the index: a rebuild of the index has just been published (the lock is held) */
static void refused_sweep_locked(void) {
    for (size_t v = 0; v < g_dbreg_nviews; v++) {
        dbreg_view_t *const rv = &g_dbreg_views[v];
        zdir_tab_t *const t = rv->refd ? atomic_load_explicit(&rv->refd->tab, memory_order_relaxed) : NULL;
        for (size_t i = 0; t && i < t->cap; i++) {
            zdir_elem_t *const e = atomic_load_explicit(&t->slot[i], memory_order_relaxed);
            const dbreg_zone_t *const z = e && e != ZDIR_TOMB ? dbreg_find(rv, e->name, e->hash) : NULL;
            if (z && refused_over(z) && !(z->flags & ZDIR_F_QUEUED)) refused_drop_locked(rv, e->name);
        }
    }
}
/* the snapshot's view gets its reference (the lock is held) */
static void refused_link_locked(view_snapshot_t *vs) {
    const dbreg_view_t *const rv = vs && vs->name && !atomic_load_explicit(&vs->refd, memory_order_relaxed) ? dbreg_view_get(vs->name, false) : NULL;
    if (!rv || !rv->refd) return;
    zdir_ref(rv->refd);
    atomic_store_explicit(&vs->refd, rv->refd, memory_order_release);
}
static bool refused_has(const dbreg_view_t *rv, const char *name) { return rv->refd && zdir_lookup(rv->refd, name); }
/* (no memory: the zone is not there for the queries, as before 0.8) */
static void refused_note_locked(dbreg_view_t *rv, const dbreg_zone_t *z) {
    if (!rv->refd && !(rv->refd = zdir_new())) return;
    refused_link_locked(snapshot_find_view(atomic_load_explicit(&g_zone_db_active, memory_order_acquire), rv->name));
    zdir_elem_t *const there = zdir_lookup(rv->refd, z->name);
    if (there) {
        there->t_load = g_refused_offer;
        there->source_id = z->source_id;
        return;
    }
    if (!zdir_reserve(rv->refd, 1)) return;
    const size_t l = strlen(z->name);
    zdir_elem_t *const e = calloc(1, sizeof(*e) + l + 1);
    if (!e) return;
    memcpy(e->name, z->name, l + 1);
    e->hash = z->hash;
    e->klen = z->klen;
    e->kind = ZDIR_K_OWNED;
    e->source_id = z->source_id;
    e->zid = ZREF_NOZID;
    e->t_load = g_refused_offer;
    atomic_init(&e->state, ZDIR_ST_REFUSED);
    (void)zdir_insert(rv->refd, e);
    atomic_fetch_add_explicit(&g_refused_n, 1, memory_order_relaxed);
}

/* The generations of the registry that a walk (dbreg_walk()) looks at: a zone left a chain / the tables were rehashed since the cursor was set. */
static _Atomic uint64_t g_walk_unlink_gen, g_walk_grow_gen;

#ifdef KARIDNS_UNIT_TEST
_Atomic int dbreg_test_add_nomem;
#endif
static dbreg_zone_t *dbreg_add(dbreg_view_t *rv, const char *name, uint32_t h) {
#ifdef KARIDNS_UNIT_TEST
    if (atomic_load(&dbreg_test_add_nomem) > 0 && atomic_fetch_sub(&dbreg_test_add_nomem, 1) > 0) return NULL;
#endif
    if (rv->count >= rv->nb) {
        size_t nnb = rv->nb ? rv->nb * 2 : 64;
        dbreg_zone_t **nt = calloc(nnb, sizeof(*nt));
        if (!nt) return NULL;
        for (size_t i = 0; i < rv->nb; i++) {
            dbreg_zone_t *z = rv->tab[i];
            while (z) {
                dbreg_zone_t *nx = z->next;
                size_t b = z->hash & (nnb - 1);
                z->next = nt[b];
                nt[b] = z;
                z = nx;
            }
        }
        free(rv->tab);
        rv->tab = nt;
        rv->nb = nnb;
        atomic_fetch_add_explicit(&g_walk_grow_gen, 1, memory_order_relaxed);
    }
    size_t l = strlen(name);
    if (l > 255) return NULL;                   /* (klen is a byte; a name has at most 255 characters in text form) */
    dbreg_zone_t *z = calloc(1, sizeof(*z) + l + 1);
    if (!z) return NULL;
    memcpy(z->name, name, l + 1);
    z->hash = h;
    z->klen = (uint8_t)zone_key_len(name);
    atomic_init(&z->state, ZDIR_ST_ABSENT);
    size_t b = h & (rv->nb - 1);
    z->next = rv->tab[b];
    rv->tab[b] = z;
    rv->count++;
    return z;
}

/* the serial of the version the element describes changes (the lock is held): what was learnt about the summary of the old one (no apex) is not true of the new one */

/* ---- 0.7 store S5 (design 6.1): the statistics of a zone that leaves memory ----
 * Only the zones in memory have counters (the eight of the entry's core).  When a zone is taken out of memory (store_detach_locked()), replaced by a newer version, or deleted, its counters are added to the
 * totals of its view (dbreg_view_t.fold; `karictl stats` adds them to the sums of the zones in memory, so the totals never go back, and the threshold alerts, which look at the change of the
 * totals, do not take a detach for a restart of the counters), and the zones with the most queries are kept, one row each, in a table of ZFOLD_TOPK rows in the heap (the zones of a million that were
 * asked for most: `karictl obspage` lists the rows of the zones that are not in memory after the zones that are).  A zone that is in memory has its own counters (since it was attached); its row is not
 * listed.  Everything here is under g_zone_db_rebuild_lock. */
static struct {
    zone_fold_row_t row[ZFOLD_TOPK];
    size_t n;
    uint64_t min_q;                  /* the smallest `queries` of a full table */
    uint64_t folded, topk_replaced;
} g_fold;

static _Atomic uint64_t g_fold_seq;      /* counts the folds (fold_entry_locked(), the registry lock held): a reader that walks the attach table without the lock and adds the folded totals to what it found asks whether one happened meanwhile */

static void fold_min_locked(void) {
    uint64_t m = UINT64_MAX;
    for (size_t i = 0; i < g_fold.n; i++)
        if (g_fold.row[i].c[ZCTR_QUERIES] < m) m = g_fold.row[i].c[ZCTR_QUERIES];
    g_fold.min_q = g_fold.n ? m : 0;
}

static zone_fold_row_t *fold_row_find_locked(const char *view, const char *zname) {
    for (size_t i = 0; i < g_fold.n; i++)
        if (strcmp(g_fold.row[i].zone, zname) == 0 && strcmp(g_fold.row[i].view, view) == 0) return &g_fold.row[i];
    return NULL;
}

/* A query that looked an entry up before the zone left memory counts itself after the fold (CI flake row 163: 3999 of 4000 queries), and a zone that a worker staged and the registry did not take
 * (dbreg_staged_retire()) has answered queries and is never folded.  So the entry is looked at once more when its grace period is over: nobody can count on it any more, and it is not freed yet.  This is the
 * object that the retire stack frees with the entry (store_retire_counted_locked()); when there is something to add, it goes on a list without a lock (the retire stack is worked off by threads that may hold any lock), and
 * the next fold or reading of the totals adds it under the lock.  Nothing is done on the query path. */
typedef struct fold_late_s {
    struct fold_late_s *next;
    zone_db_entry_t *e;
    void *obj;                       /* what the retire frees with the entry, and how */
    void (*fn)(void *);
    const char *view;                /* (interned: zone_view_name()) */
    uint64_t c[ZCTR_N];              /* what was folded; on the list: what came after it */
    char zone[];
} fold_late_t;
static _Atomic(fold_late_t *) g_fold_late;

/* the retire of an entry that left memory: its grace period is over */
static void fold_late_cb(void *p) {
    fold_late_t *l = p;
    bool any = false;
    for (int k = 0; k < ZCTR_N; k++) {
        const uint64_t now = zone_ctr_get(l->e, k);
        l->c[k] = now >= l->c[k] ? now - l->c[k] : (uint32_t)(now - l->c[k]);      /* (an entry with no extension counts in 32 bits) */
        any |= l->c[k] != 0;
    }
    atomic_fetch_add_explicit(&g_gone_queries, l->c[ZCTR_QUERIES], memory_order_relaxed);
    l->fn(l->obj);
    if (!any) {
        free(l);
        return;
    }
    l->next = atomic_load_explicit(&g_fold_late, memory_order_relaxed);
    while (!atomic_compare_exchange_weak_explicit(&g_fold_late, &l->next, l, memory_order_release, memory_order_relaxed)) {}
}

static void fold_late_drain_locked(void) {
    if (!atomic_load_explicit(&g_fold_late, memory_order_relaxed)) return;
    bool rows = false;
    for (fold_late_t *l = atomic_exchange_explicit(&g_fold_late, NULL, memory_order_acquire), *nx; l; l = nx) {
        nx = l->next;
        dbreg_view_t *rv = dbreg_view_get(l->view, false);
        zone_fold_row_t *r = fold_row_find_locked(l->view, l->zone);       /* (no row: the zone is not among the most asked for, or was deleted) */
        for (int k = 0; k < ZCTR_N; k++) {
            if (rv) rv->fold[k] += l->c[k];
            if (r) r->c[k] += l->c[k];
        }
        rows |= r != NULL;
        free(l);
    }
    if (rows) fold_min_locked();
}

/* folded: what was added, for store_retire_counted_locked() */
static void fold_entry_locked(dbreg_view_t *rv, const char *zname, const zone_db_entry_t *e, bool topk, uint64_t folded[ZCTR_N]) {
    fold_late_drain_locked();
    atomic_fetch_add_explicit(&g_fold_seq, 1, memory_order_acq_rel);          /* (before the counters move: the step that follows, the removal from the attach table or the new entry, is in the same hold of the lock) */
    uint64_t c[ZCTR_N];
    for (int k = 0; k < ZCTR_N; k++) folded[k] = c[k] = zone_ctr_get(e, k);
    for (int k = 0; k < ZCTR_N; k++) rv->fold[k] += c[k];
    rv->fold_zones++;
    g_fold.folded++;
    if (!topk || c[ZCTR_QUERIES] == 0) return;
    zone_fold_row_t *r = fold_row_find_locked(rv->name, zname);
    if (r) {
        for (int k = 0; k < ZCTR_N; k++) r->c[k] += c[k];
        r->detaches++;
        fold_min_locked();
        return;
    }
    if (g_fold.n < ZFOLD_TOPK) {
        r = &g_fold.row[g_fold.n++];
    } else {
        if (c[ZCTR_QUERIES] <= g_fold.min_q) return;           /* (not among the most asked for) */
        size_t at = 0;
        for (size_t i = 1; i < g_fold.n; i++)
            if (g_fold.row[i].c[ZCTR_QUERIES] < g_fold.row[at].c[ZCTR_QUERIES]) at = i;
        r = &g_fold.row[at];
        g_fold.topk_replaced++;
    }
    memset(r, 0, sizeof(*r));
    snprintf(r->view, sizeof(r->view), "%s", rv->name);
    snprintf(r->zone, sizeof(r->zone), "%s", zname);
    for (int k = 0; k < ZCTR_N; k++) r->c[k] = c[k];
    r->detaches = 1;
    fold_min_locked();
}

/* the zone is deleted from the database: what it was asked for stays in the totals of its view, the row of the table goes */
static void fold_forget_locked(const dbreg_view_t *rv, const char *zname) {
    for (size_t i = 0; i < g_fold.n; i++) {
        if (strcmp(g_fold.row[i].zone, zname) == 0 && strcmp(g_fold.row[i].view, rv->name) == 0) {
            g_fold.row[i] = g_fold.row[--g_fold.n];
            fold_min_locked();
            return;
        }
    }
}

/* the sum of the folded counters of every view and the sequence number of the folds at that moment (the lock is held, so every fold before it is complete: the zone it folded is out of the attach table) */
void dbreg_fold_totals_seq(uint64_t out[ZCTR_N], uint64_t *zones, uint64_t *seq) {
    for (int k = 0; k < ZCTR_N; k++) out[k] = 0;
    uint64_t nz = 0;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    fold_late_drain_locked();
    for (size_t v = 0; v < g_dbreg_nviews; v++) {
        for (int k = 0; k < ZCTR_N; k++) out[k] += g_dbreg_views[v].fold[k];
        nz += g_dbreg_views[v].fold_zones;
    }
    if (seq) *seq = atomic_load_explicit(&g_fold_seq, memory_order_acquire);
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    if (zones) *zones = nz;
}
void dbreg_fold_totals(uint64_t out[ZCTR_N], uint64_t *zones) { dbreg_fold_totals_seq(out, zones, NULL); }
uint64_t dbreg_fold_seq(void) { return atomic_load_explicit(&g_fold_seq, memory_order_acquire); }

bool dbreg_fold_view_totals(const char *view, uint64_t out[ZCTR_N], uint64_t *zones) {
    for (int k = 0; k < ZCTR_N; k++) out[k] = 0;
    if (zones) *zones = 0;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    fold_late_drain_locked();
    dbreg_view_t *rv = view ? dbreg_view_get(view, false) : NULL;
    if (rv) {
        for (int k = 0; k < ZCTR_N; k++) out[k] = rv->fold[k];
        if (zones) *zones = rv->fold_zones;
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return rv != NULL;
}

static int fold_row_cmp(const void *a, const void *b) {
    const zone_fold_row_t *x = a, *y = b;
    return x->c[ZCTR_QUERIES] < y->c[ZCTR_QUERIES] ? 1 : x->c[ZCTR_QUERIES] > y->c[ZCTR_QUERIES] ? -1 : strcmp(x->zone, y->zone);
}

size_t dbreg_fold_topk(zone_fold_row_t *out, size_t max) {
    size_t n = 0;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    fold_late_drain_locked();
    for (size_t i = 0; i < g_fold.n && n < max; i++) {
        const zone_fold_row_t *r = &g_fold.row[i];
        dbreg_view_t *rv = dbreg_view_get(r->view, false);
        dbreg_zone_t *z = rv ? dbreg_find(rv, r->zone, zdir_name_hash(r->zone)) : NULL;
        if (z && zdir_entry(z)) continue;                      /* (it is in memory again: its own counters are listed) */
        out[n++] = *r;
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    if (n > 1) qsort(out, n, sizeof(*out), fold_row_cmp);
    return n;
}

void dbreg_fold_stats(uint64_t *folded, uint64_t *rows, uint64_t *replaced) {
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    if (folded) *folded = g_fold.folded;
    if (rows) *rows = g_fold.n;
    if (replaced) *replaced = g_fold.topk_replaced;
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
}


static void zdir_set_serial_locked(dbreg_zone_t *z, uint32_t serial) {
    if (atomic_load_explicit(&z->serial, memory_order_relaxed) != serial) z->flags &= (uint16_t)~ZDIR_F_NOAPEX;
    atomic_store_explicit(&z->serial, serial, memory_order_relaxed);
}

static void dbreg_unlink(dbreg_view_t *rv, dbreg_zone_t *z) {
    refused_drop_locked(rv, z->name);
    if (z->loose) {
        z->loose = false;
        g_heap_loose--;
    }
    if (z->pin_charge) {
        g_stored_pinned -= z->pin_charge;
        z->pin_charge = 0;
        atomic_store_explicit(&g_cache_pinned_bytes, g_stored_pinned, memory_order_relaxed);
    }
    atomic_fetch_add_explicit(&g_walk_unlink_gen, 1, memory_order_relaxed);
    dbreg_zone_t **pp = &rv->tab[z->hash & (rv->nb - 1)];
    while (*pp && *pp != z) pp = &(*pp)->next;
    if (*pp) {
        *pp = z->next;
        rv->count--;   /* only what was in the chain */
    }
}

static bool dbreg_queue_reserve(zdir_elem_t ***arr, size_t n, size_t *cap) {
    if (n < *cap) return true;
    size_t nc = *cap ? *cap * 2 : 16;
    zdir_elem_t **na = realloc(*arr, nc * sizeof(**arr));
    if (!na) return false;
    *arr = na;
    *cap = nc;
    return true;
}

/* does the view write `zone "name" { in-view ... }` for a zone of the database of another view (D1a phase 2)?  Like a zone { } block it hides a zone of this name in the
 * view's own source (D-PRIO) */
static bool config_view_names_in_view(const server_config_t *cfg, const char *view, const char *name) {
    for (const view_config_t *v = cfg->views; v; v = v->next) {
        if (view && view[0] != '\0' && strcasecmp(v->name, view) != 0) continue;
        const zone_config_t *stub = view_find_in_view(v, name);
        if (stub && stub->ext->iv->db_target) return true;
    }
    return false;
}

#ifdef KARIDNS_UNIT_TEST
_Thread_local void (*dbreg_test_look_hook)(void);
#endif
typedef struct {
    const void *cfg;                    /* the configuration that was looked at (only compared) and its generation */
    uint64_t gen;
    bool hides;
} cfg_look_t;
static bool config_view_database_none(const server_config_t *cfg, const char *view) {
    for (const view_config_t *v = cfg && view ? cfg->views : NULL; v; v = v->next)
        if (v->name && strcasecmp(v->name, view) == 0) return v->database_none;
    return false;
}
/* does the configuration hide a DB zone of this name in this view: the view takes none ("database none;"), or a zone of the configuration has the name? (D-PRIO: file, program, forward and
 * secondary zones all come from zone {} statements) */
static cfg_look_t dbreg_config_look(const char *view, const char *name) {
    cfg_look_t l = { NULL, 0, false };
    rcu_aux_read_lock();
    server_config_t *cfg = acquire_config_snapshot();
    if (cfg) {
        l.cfg = cfg;
        l.gen = cfg->generation;
        l.hides = config_view_database_none(cfg, view) || find_zone_config_in_view(cfg, view, name) != NULL || config_view_names_in_view(cfg, view, name);
    }
    release_config_snapshot(cfg);
    rcu_aux_read_unlock();
#ifdef KARIDNS_UNIT_TEST
    if (dbreg_test_look_hook) {
        void (*h)(void) = dbreg_test_look_hook;
        dbreg_test_look_hook = NULL;
        h();                                                        /* (a reconfiguration of a test, between the look and the lock of the caller) */
    }
#endif
    return l;
}
static bool dbreg_config_shadows(const char *view, const char *name) { return dbreg_config_look(view, name).hides; }
bool dbreg_config_hides(const char *view, const char *name) { return dbreg_config_shadows(view, name); }

/* "database none;": the view takes no zone of the database.  The store may still have the records of a time when it did: no loader says that they are gone. */
bool view_database_none(const char *view) {
    rcu_aux_read_lock();
    server_config_t *cfg = acquire_config_snapshot();
    const bool none = config_view_database_none(cfg, view);
    release_config_snapshot(cfg);
    rcu_aux_read_unlock();
    return none;
}

/* does the snapshot of the view hide a zone of the database of this name: a zone { } block, a zone of another view, a name shared from another view's database, or "database none;" */
static bool snap_view_hides_db(const view_snapshot_t *vs, const char *name) {
    if (vs->db_none) return true;
    const zdir_elem_t *el = vs->dir ? zdir_lookup(vs->dir, name) : NULL;
    if (el && (el->kind & (ZDIR_K_STATIC | ZDIR_K_SHARED))) return true;
    const size_t klen = zone_key_len(name);
    return zdir_ivdb_src(vs, calc_fnv1a_strn(name, klen), name, klen) != NULL;
}

/* The same decision with the registry lock held, from the look the caller made before it took the lock.  What counts is the snapshot that is served: its rebuild has marked the registry's elements
 * (dbreg_collect_view_locked()) and the next one marks them again, so an element that is registered now gets the mark of the zones of that snapshot.  The look is of the configuration in force, which is another one
 *   - when a whole reconfiguration came between the look and the lock: the zone was then registered as hidden although it is shown (in memory, found by no query, until the next change of the zone), or the other way;
 *   - from the publication of a configuration to the end of its rebuild, which reads zone files, or for good when the rebuild failed: a zone that the new one hides must be served until its own zone is.
 * The snapshot knows the configuration it was built from.  When it is not the one of the look its elements say it: a zone { } block (STATIC), a zone of another view (SHARED), or a name shared from another view's
 * database.  The pointer alone would not do: the two buffers of the configuration are used in turn, so the generation, which every publication counts up, is compared with it. */
static bool dbreg_config_hides_locked(const cfg_look_t *l, const char *view, const char *name) {
    zone_db_snapshot_t *snap = atomic_load_explicit(&g_zone_db_active, memory_order_acquire);
    if (!snap || !snap->built_cfg || !l->cfg || (snap->built_cfg == l->cfg && snap->built_gen == l->gen)) return l->hides;
    const view_snapshot_t *vs = snapshot_find_view(snap, view);
    if (!vs) return false;                                          /* (a view of the new configuration: it has no zones yet) */
    return snap_view_hides_db(vs, name);
}

/* why a zone that dbreg_config_hides_locked() says is hidden is (for the status of the zone); the lock is held */
static uint8_t dbreg_config_hidden_by_locked(const char *view) {
    const view_snapshot_t *vs = snapshot_find_view(atomic_load_explicit(&g_zone_db_active, memory_order_acquire), view);
    return vs && vs->db_none ? DBREG_SH_VIEW : DBREG_SH_CONFIG;
}

/* Is the registry's element a zone that is, or can be, served: it has data, or its data is out of memory (taken out, or left out because of the
 * limit: state ABSENT or LOADING, with the digest the loader sent).  An element that was only ever rejected (state ERROR) is not one.  Everything that
 * lists the zones of a view for a rebuild, a count or a catalog check uses this, not the entry alone: a zone out of memory must not leave the index. */
static inline bool dbreg_zone_known(const dbreg_zone_t *z) {
    return zdir_entry(z) != NULL || (z->digest != NULL && !zdir_st_failed(atomic_load_explicit(&z->state, memory_order_relaxed)));
}

/* ---- 0.7 store S5 (design 6.7): the errors of rejected zones ----
 * The text of the last rejection of a zone is not kept in a malloc block of the zone's registry element (and a rejected zone of the store has no element at all): it goes to a ring of DBREG_ERR_SLOTS slots in
 * the process (static, so that a server with no rejections never touches the pages), one slot for a (view, zone), found by a hash index.  A zone's text is replaced by its next rejection and removed when a
 * version of the zone is registered; when the ring is full the oldest text goes.  `zonestatus` asks for it by name (dbreg_err_get()).  A store that keeps the ring in a file (err.ring, by zone id) installs
 * its functions with dbreg_err_set_sink(); the memory ring then answers first and the sink behind it.  Its own mutex, the innermost: the functions may be called with the registry lock or without it.  The sink is
 * never called with that mutex held, and a writer of the registry calls the sink's put and clear only after it has released the registry lock (dbreg_err_forget() + dbreg_err_sink_clear()); a sink's get is a lookup, not a scan. */
#define DBREG_ERR_SLOTS 512
#define DBREG_ERR_IX 2048                      /* a power of two, more than twice the slots */
#define DBREG_ERR_TEXT 192
#define DBREG_ERR_EMPTY 0xFFFFu
#define DBREG_ERR_TOMB 0xFFFEu
typedef struct {
    uint32_t hash;
    bool used;
    char view[KARIDNS_VIEW_NAME_MAX];
    char zone[256];
    char text[DBREG_ERR_TEXT];
} dbreg_err_slot_t;
static struct {
    pthread_mutex_t mu;
    dbreg_err_slot_t slot[DBREG_ERR_SLOTS];
    uint16_t ix[DBREG_ERR_IX];
    bool ix_init;
    size_t head;                               /* the next slot to take: the oldest */
    _Atomic size_t n;                          /* texts in the ring */
    _Atomic uint64_t noted, dropped;           /* texts written, texts that were pushed out by newer ones */
    const dbreg_err_sink_t *_Atomic sink;
} g_err = { .mu = PTHREAD_MUTEX_INITIALIZER };

static uint32_t err_hash(const char *view, const char *zone) {
    uint32_t h = 2166136261u;
    for (const char *p = view; *p; p++) h = (h ^ (uint8_t)*p) * 16777619u;
    h = (h ^ 0xFFu) * 16777619u;
    for (const char *p = zone; *p; p++) h = (h ^ (uint8_t)*p) * 16777619u;
    return h;
}
static void err_ix_init_locked(void) {
    if (g_err.ix_init) return;
    for (size_t i = 0; i < DBREG_ERR_IX; i++) g_err.ix[i] = DBREG_ERR_EMPTY;
    g_err.ix_init = true;
}
/* the index cell of (view, zone), or DBREG_ERR_IX when there is none */
static size_t err_find_locked(const char *view, const char *zone, uint32_t h) {
    for (size_t i = h & (DBREG_ERR_IX - 1), n = 0; n < DBREG_ERR_IX; i = (i + 1) & (DBREG_ERR_IX - 1), n++) {
        const uint16_t s = g_err.ix[i];
        if (s == DBREG_ERR_EMPTY) return DBREG_ERR_IX;
        if (s != DBREG_ERR_TOMB && g_err.slot[s].hash == h && strcmp(g_err.slot[s].zone, zone) == 0 && strcmp(g_err.slot[s].view, view) == 0) return i;
    }
    return DBREG_ERR_IX;
}
static void err_drop_cell_locked(size_t cell) {
    const uint16_t s = g_err.ix[cell];
    g_err.slot[s].used = false;
    g_err.ix[cell] = DBREG_ERR_TOMB;
    atomic_fetch_sub_explicit(&g_err.n, 1, memory_order_relaxed);
}

void dbreg_err_set_sink(const dbreg_err_sink_t *sink) { atomic_store_explicit(&g_err.sink, sink, memory_order_release); }

/* what the file ring checks a text against: the zone's name (a zone id is reused after a delete) */
static uint32_t err_tag(const char *view, const char *zone) { return err_hash(view, zone) & 0xFFFFFFu; }

/* Forget the zone's text in the ring in memory (the mutex of the ring only: it may be called with the registry lock held).  true: a sink is installed, and dbreg_err_sink_clear(zid) is to follow
 * when the caller holds no lock (the file ring is written there). */
bool dbreg_err_forget(const char *view, const char *zone) {
    if (!view || !zone) return false;
    const bool sink = atomic_load_explicit(&g_err.sink, memory_order_acquire) != NULL;
    if (atomic_load_explicit(&g_err.n, memory_order_relaxed) == 0) return sink;          /* (the common case of a registered version: nothing to forget in memory) */
    if (strlen(zone) > 255) return sink;
    pthread_mutex_lock(&g_err.mu);
    err_ix_init_locked();
    const size_t cell = err_find_locked(view, zone, err_hash(view, zone));
    if (cell != DBREG_ERR_IX) err_drop_cell_locked(cell);
    pthread_mutex_unlock(&g_err.mu);
    return sink;
}
void dbreg_err_sink_clear(uint32_t zid) {
    const dbreg_err_sink_t *sk = atomic_load_explicit(&g_err.sink, memory_order_acquire);
    if (sk && sk->clear && zid != 0xFFFFFFFFu) sk->clear(zid);
}

/* the last rejection of the zone: text (NULL: forget the zone's).  zid: the zone's id in the store (a sink keeps its text by id), STORE_NONE / 0xFFFFFFFF when it has none; stamp: the version stamp of the
 * zone's record (dbreg_err_stamp()), which the sink keeps with the text and compares at the next read.  The sink is called with no lock of the ring held, and the caller must hold none either. */
void dbreg_err_note_st(const char *view, const char *zone, uint32_t zid, uint64_t stamp, const char *text) {
    if (!view || !zone) return;
    if (!text) {
        if (dbreg_err_forget(view, zone)) dbreg_err_sink_clear(zid);
        return;
    }
    if (strlen(zone) > 255) return;
    pthread_mutex_lock(&g_err.mu);
    err_ix_init_locked();
    const uint32_t h = err_hash(view, zone);
    size_t cell = err_find_locked(view, zone, h);
    dbreg_err_slot_t *sl;
    if (cell != DBREG_ERR_IX) {
        sl = &g_err.slot[g_err.ix[cell]];
    } else {
        sl = &g_err.slot[g_err.head];
        if (sl->used) {                                      /* the oldest text is pushed out */
            const size_t oc = err_find_locked(sl->view, sl->zone, sl->hash);
            if (oc != DBREG_ERR_IX) err_drop_cell_locked(oc);
            atomic_fetch_add_explicit(&g_err.dropped, 1, memory_order_relaxed);
        }
        g_err.head = (g_err.head + 1) % DBREG_ERR_SLOTS;
        sl->hash = h;
        sl->used = true;
        snprintf(sl->view, sizeof(sl->view), "%s", view);
        snprintf(sl->zone, sizeof(sl->zone), "%s", zone);
        size_t i = h & (DBREG_ERR_IX - 1);
        while (g_err.ix[i] != DBREG_ERR_EMPTY && g_err.ix[i] != DBREG_ERR_TOMB) i = (i + 1) & (DBREG_ERR_IX - 1);
        g_err.ix[i] = (uint16_t)(sl - g_err.slot);
        atomic_fetch_add_explicit(&g_err.n, 1, memory_order_relaxed);
    }
    snprintf(sl->text, sizeof(sl->text), "%s", text);
    atomic_fetch_add_explicit(&g_err.noted, 1, memory_order_relaxed);
    pthread_mutex_unlock(&g_err.mu);
    const dbreg_err_sink_t *sk = atomic_load_explicit(&g_err.sink, memory_order_acquire);
    if (sk && sk->put && zid != 0xFFFFFFFFu) sk->put(zid, err_tag(view, zone), stamp, text);
}
void dbreg_err_note(const char *view, const char *zone, uint32_t zid, const char *text) { dbreg_err_note_st(view, zone, zid, 0, text); }

bool dbreg_err_get_st(const char *view, const char *zone, uint32_t zid, uint64_t stamp, char *out, size_t cap) {
    if (!view || !zone || !out || !cap) return false;
    out[0] = '\0';
    bool ok = false;
    if (atomic_load_explicit(&g_err.n, memory_order_relaxed) != 0 && strlen(zone) <= 255) {
        pthread_mutex_lock(&g_err.mu);
        err_ix_init_locked();
        const size_t cell = err_find_locked(view, zone, err_hash(view, zone));
        if (cell != DBREG_ERR_IX) {
            snprintf(out, cap, "%s", g_err.slot[g_err.ix[cell]].text);
            ok = true;
        }
        pthread_mutex_unlock(&g_err.mu);
    }
    const dbreg_err_sink_t *sk = atomic_load_explicit(&g_err.sink, memory_order_acquire);
    if (!ok && sk && sk->get && zid != 0xFFFFFFFFu) ok = sk->get(zid, err_tag(view, zone), stamp, out, cap);
    return ok;
}
bool dbreg_err_get(const char *view, const char *zone, uint32_t zid, char *out, size_t cap) { return dbreg_err_get_st(view, zone, zid, 0, out, cap); }
/* the version stamp of a record as the file ring keeps it with a text: the text is for that version of the zone, and is not shown for another */
static uint64_t dbreg_err_stamp(const dbdir_rec_t *r) { return r->stamp_gen ^ (r->stamp_time * 0x9E3779B97F4A7C15ull); }
bool dbreg_err_get_version(const char *view, const char *zone, uint32_t zid, uint64_t gen, uint64_t time, char *out, size_t cap) {
    const dbdir_rec_t r = { .stamp_gen = gen, .stamp_time = time };
    return dbreg_err_get_st(view, zone, zid, dbreg_err_stamp(&r), out, cap);
}

void dbreg_err_stats(size_t *n, uint64_t *noted, uint64_t *dropped) {
    if (n) *n = atomic_load_explicit(&g_err.n, memory_order_relaxed);
    if (noted) *noted = atomic_load_explicit(&g_err.noted, memory_order_relaxed);
    if (dropped) *dropped = atomic_load_explicit(&g_err.dropped, memory_order_relaxed);
}

static void dbreg_err_clear_all(void) {
    pthread_mutex_lock(&g_err.mu);
    memset(g_err.slot, 0, sizeof(g_err.slot));
    g_err.ix_init = false;
    g_err.head = 0;
    atomic_store(&g_err.n, 0);
    atomic_store(&g_err.noted, 0);
    atomic_store(&g_err.dropped, 0);
    atomic_store(&g_err.sink, NULL);
    pthread_mutex_unlock(&g_err.mu);
}
#ifdef KARIDNS_UNIT_TEST
void dbreg_err_reset_for_test(void) { dbreg_err_clear_all(); }
#endif


/* the directory of a view in the active snapshot (the active snapshot is stable while the lock is held: only lock holders replace it) */
static zdir_t *dbreg_active_dir_locked(const char *view) {
    zone_db_snapshot_t *snap = atomic_load_explicit(&g_zone_db_active, memory_order_acquire);
    view_snapshot_t *vs = snapshot_find_view(snap, view);
    return vs ? vs->dir : NULL;
}

_Atomic bool g_replica_recheck;
static _Atomic bool g_replica_refused;            /* a name of a feed was not taken because of a zone of the database or a member of a catalog: when one leaves, the feeds are looked at */

/* the caller has let go of the lock, or has it: the refusal was noted with the lock held */
static void replica_name_free(void) {
    if (atomic_load(&g_replica_refused)) atomic_store_explicit(&g_replica_recheck, true, memory_order_release);
}

/* D17-1: a catalog member has the name of a DB zone (DBREG_SH_CATALOG), or a zone of a feed (DBREG_SH_REPLICA); else DBREG_SH_NONE.  The DB zone wins: the commit marks it hidden, and the next delta takes
 * the member out and shows the zone; for a replica the thread of the feeds does (dbreg_holder_yields_locked()) */
static uint8_t dbreg_holder_locked(const char *view, const char *name) {
    zone_db_entry_t *e = zdir_entry(zdir_lookup(dbreg_active_dir_locked(view), name));
    return entry_is_replica(e) ? DBREG_SH_REPLICA : e && e->is_catalog_member ? DBREG_SH_CATALOG : DBREG_SH_NONE;
}

/* D17-1 (the lock is held): a DB zone was registered behind a catalog member of its name: the next delta looks for such members (tick_full) and gives the name to the zone.  The member list of the
 * catalog keeps the member; the catalog is processed again when a DB zone leaves (g_catalog_skipped).  Behind a replica: the thread of the feeds is told, and only it takes the replica out */
static void dbreg_holder_yields_locked(dbreg_view_t *rv, uint8_t by) {
    if (by == DBREG_SH_REPLICA) atomic_store_explicit(&g_replica_recheck, true, memory_order_release);
    if (by != DBREG_SH_CATALOG) return;
    atomic_fetch_add(&g_catalog_skipped, 1);
    if (rv->tick_full) return;
    rv->tick_full = true;
    atomic_fetch_add_explicit(&g_dbreg_pending, 1, memory_order_relaxed);
}

/* does the version that the entry serves have ALIAS records?  (0.7 B2: the scan of the alias thread is asked for when such an entry comes or goes) */
static bool entry_has_alias(const zone_db_entry_t *e) {
    if (!e) return false;
    rcu_aux_read_lock();                                          /* (the version: see version_held_bytes()) */
    const zone_version_t *v = atomic_load_explicit(&e->rcu.active, memory_order_acquire);
    const bool has = v && v->image && (v->image->flags & ZONE_IMAGE_F_ALIAS);
    rcu_aux_read_unlock();
    return has;
}

/* an element that the alias thread may have a job for: its flag says so (set when the registry committed the entry) or the version it serves has ALIAS */
static bool elem_has_alias(zdir_elem_t *z) { return (z->flags & ZDIR_F_ALIAS) || entry_has_alias(zdir_entry(z)); }

/* the serial that a secondary of the database answers with, for the primary that takes its place: its own secondaries have that version (NOTIFY).  false: not a secondary, or one without data */
static bool db_secondary_serial(const zone_db_entry_t *e, uint32_t *serial) {
    if (!dbreg_entry_is_db_secondary(e)) return false;
    rcu_aux_read_lock();                                          /* (the version: see version_held_bytes()) */
    const zone_version_t *v = atomic_load_explicit(&e->rcu.active, memory_order_acquire);
    const bool has = v && v->image && v->image->n_rrs > 0;
    rcu_aux_read_unlock();
    *serial = atomic_load_explicit(&e->serial, memory_order_relaxed);
    return has;
}

/* what the directory keeps of a zone that the entry says: state, the flags of the image, the SOA timers */
static void zdir_elem_sync(zdir_elem_t *z, zone_db_entry_t *entry) {
    uint16_t f = (uint16_t)(z->flags & ~(ZDIR_F_PRESIGNED | ZDIR_F_ALIAS | ZDIR_F_WILDCARD | ZDIR_F_PIN | ZDIR_F_NOCACHE));
    const zone_config_t *dc = entry->source == ZONE_SRC_DB ? atomic_load_explicit(&entry->dbcfg, memory_order_acquire) : NULL;
    uint8_t cm = dc ? zext(dc)->cache_mode : 0;                    /* the `cache` setting: 1 pin, 2 no-cache (database { memory-limit }) */
    if (cm == 1) f |= ZDIR_F_PIN;
    else if (cm == 2) f |= ZDIR_F_NOCACHE | ZDIR_F_EVICT_NEXT;
    rcu_aux_read_lock();                                           /* (the version: see version_held_bytes()) */
    const zone_version_t *v = atomic_load_explicit(&entry->rcu.active, memory_order_acquire);
    const zone_image_t *img = v ? v->image : NULL;
    if (img) {
        if (img->flags & ZONE_IMAGE_F_ALIAS) f |= ZDIR_F_ALIAS;
        if (img->flags & ZONE_IMAGE_F_WILDCARD) f |= ZDIR_F_WILDCARD;
        if (img->n_nsec > 0 || img->n_n3chains > 0) f |= ZDIR_F_PRESIGNED;
    }
    rcu_aux_read_unlock();
    z->flags = f;
    z->sig_hold = 0;                                               /* (a version is registered: what signer-wait held is no longer the one served) */
    atomic_store_explicit(&z->state, ZDIR_ST_RESIDENT, memory_order_release);
    z->refresh = atomic_load_explicit(&entry->refresh, memory_order_relaxed);
    z->retry = atomic_load_explicit(&entry->retry, memory_order_relaxed);
    z->expire = atomic_load_explicit(&entry->expire, memory_order_relaxed);
}

static bool apex_replace_locked(dbreg_zone_t *z, zdir_apex_t *apex);
static void mark_loaded_locked(dbreg_zone_t *z, bool bg);

/* what dbreg_attach_store() asks of the directory's element at the moment of the commit: the version the attach read the store's record for */
static bool dbreg_offered_still_locked(const dbreg_zone_t *z, const dbreg_attach_info_t *o) {
    return z && !(z->flags & ZDIR_F_DELETED) && !zdir_entry(z) && z->source_id == o->source_id && zdir_serial(z) == o->serial &&
           (!o->digest_set || (z->digest && memcmp(z->digest, o->digest, 32) == 0));
}

/* ------------------------------------------------------------------------------------------------------------- */
/* 0.7 store S3: database zones that live in the zone store (design 4.1, 6.3).  The store's index is their directory: a registry element exists  */
/* only while the zone is in memory (or on its way into it: LOADING) and has ZDIR_K_STORED; the attach table (g_dbdir->attach_put) reaches it, */
/* the index of the view never does, so nothing here publishes a zone-database snapshot.  What leaves the table is retired by the epoch RCU.  */
/* ------------------------------------------------------------------------------------------------------------- */

/* a zone that the store keeps: a primary of the database */
static bool store_zone_entry(const zone_db_entry_t *e) {
    return e && e->source == ZONE_SRC_DB && !e->is_secondary && !e->is_catalog_member && e->kind == ZONE_KIND_PRIMARY;
}

/* the element goes (it was taken out of the attach table and the registry, a grace period ago); its entry is the retire's business */
static void store_elem_free_cb(void *p) {
    zdir_elem_t *z = p;
    free(z->digest);
    free(atomic_load_explicit(&z->apex, memory_order_relaxed));
    zone_ext_shared_unref(zdir_settings(z, NULL));
    free(z);
}
static void noop_free_cb(void *p) { (void)p; }
static char g_noop_obj;

/* The entry `e` (with the element or without it) was taken out of the readers' reach: one reference of the registry is given back after the grace period (zone_retire_object() keeps
 * the entry alive for the readers until then and frees it when the last reference goes).  obj / fn: what is freed with it (the element), or nothing.  The lock may be held. */
static void store_retire_locked(zone_db_entry_t *e, void *obj, void (*fn)(void *)) {
    uint64_t ep = rcu_writer_advance_epoch();
    if (zone_retire_object(e, obj, fn, ep)) {
        zone_entry_unref(e);
        return;
    }
    /* no memory for the retire node: wait for the grace period here (rare).  A reader that stays keeps the object and the entry (leaked):
     * the entry's last reference must not go while a reader can still reach it through the object. */
    if (!rcu_writer_wait_or_leak(ep, 60000, "a zone element")) return;
    fn(obj);
    zone_entry_unref(e);
}

/* What the retire of an entry that counted queries frees with it: obj, and what the entry counted after `folded` was read (NULL: nothing of it was folded) goes into the totals (fold_late_cb(), which *fn becomes).
 * No memory for it: obj and *fn as they are, the late counts are lost. */
static void *fold_late_wrap(zone_db_entry_t *e, const char *zname, const uint64_t folded[ZCTR_N], void *obj, void (**fn)(void *)) {
    const size_t l = strlen(zname) + 1;
    fold_late_t *w = malloc(sizeof(*w) + l);
    if (!w) return obj;
    w->next = NULL;
    w->e = e;
    w->obj = obj;
    w->fn = *fn;
    w->view = e->view_name;
    for (int k = 0; k < ZCTR_N; k++) w->c[k] = folded ? folded[k] : 0;
    memcpy(w->zone, zname, l);
    *fn = fold_late_cb;
    return w;
}
/* store_retire_locked() for an entry that was folded (fold_entry_locked()) */
static void store_retire_counted_locked(zone_db_entry_t *e, const char *zname, const uint64_t folded[ZCTR_N], void *obj, void (*fn)(void *)) {
    obj = fold_late_wrap(e, zname, folded, obj, &fn);
    store_retire_locked(e, obj, fn);
}

/* ---- 0.7 fix 7 (the worker's attach): staged elements ----
 * A worker that finds the image of a zone in the page cache makes the entry itself (dns_db_store.c) and answers from it at once; it takes no lock of the registry.  What it publishes for the
 * lookup is a staged element: a zdir_elem_t that is not in the registry (no name table, no cache manager), only in the staging table of dns_db_store.c, and that holds the entry and the record
 * the entry was made from.  A store thread then registers the entry as an attach does (dbreg_attach_store() with the record the staged element holds: nothing changed since, or the zone
 * is not registered and the staged element goes) and takes the staged element away.  The entry is the registry's from the registration; the staged element has its own retire (below). */
static void staged_free_cb(void *p) { free(p); }

zdir_elem_t *dbreg_staged_new(const char *name, uint16_t sview, const dbdir_rec_t *rec, zone_db_entry_t *entry) {
    const size_t l = strlen(name);
    if (l < 2 || l > 255) return NULL;
    zdir_elem_t *z = calloc(1, sizeof(*z) + l + 1 + 32 + sizeof(uint32_t) + 1);      /* (the name, the digest, then the sequence word of the record and whether it is set: dbreg_staged_rec()) */
    if (!z) return NULL;
    memcpy(z->name, name, l + 1);
    z->hash = zdir_name_hash(name);
    z->klen = (uint8_t)zone_key_len(name);
    z->kind = ZDIR_K_STORED;
    z->zid = rec->zid;
    z->sview = sview;
    z->source_id = rec->source_id;
    atomic_init(&z->serial, rec->serial);
    z->digest = (uint8_t *)z->name + l + 1;
    memcpy(z->digest, rec->digest, 32);
    {
        const uint32_t sq = rec->seq_set ? rec->seq : 0;
        memcpy(z->digest + 32, &sq, sizeof(sq));
        z->digest[32 + sizeof(sq)] = (uint8_t)((rec->seq_set ? 1 : 0) | (rec->flags & STORE_F_REJECTED_NEW ? 2 : 0));
    }
    z->flags = (uint16_t)((rec->flags & 0x1 ? ZDIR_F_PRESIGNED : 0) | (rec->flags & 0x2 ? ZDIR_F_ALIAS : 0) | (rec->flags & 0x4 ? ZDIR_F_WILDCARD : 0));
    z->last_result = DBREG_APPLIED;
    zdir_elem_sync(z, entry);
    atomic_store_explicit(&z->entry, entry, memory_order_release);
    return z;
}

/* the record a staged element was made from (what dbreg_attach_store() compares with the store's) */
void dbreg_staged_rec(const zdir_elem_t *z, dbdir_rec_t *rec) {
    memset(rec, 0, sizeof(*rec));
    rec->zid = z->zid;
    rec->state = 2;                                           /* STORE_STATE_STORED */
    rec->flags = (uint16_t)((z->flags & ZDIR_F_PRESIGNED ? 0x1 : 0) | (z->flags & ZDIR_F_ALIAS ? 0x2 : 0) | (z->flags & ZDIR_F_WILDCARD ? 0x4 : 0));
    rec->serial = atomic_load_explicit(&z->serial, memory_order_relaxed);
    rec->source_id = z->source_id;
    memcpy(rec->digest, z->digest, 32);
    memcpy(&rec->seq, z->digest + 32, sizeof(rec->seq));
    rec->seq_set = (z->digest[32 + sizeof(rec->seq)] & 1) != 0;
    if (z->digest[32 + sizeof(rec->seq)] & 2) rec->flags |= STORE_F_REJECTED_NEW;
}

/* The staged element leaves (it was taken out of the staging table by the caller) and the registry did not take its entry (the zone is in memory already, changed, or gone): the element is freed after
 * the grace period, which a reader that found it in the table has to leave first, and the entry's one reference goes too (the entry with the last reader).  Elements whose entry the registry took are
 * freed by dns_db_store.c (dbreg_staged_free(), after its own grace period: they hold no reference of the entry). */
void dbreg_staged_retire(zdir_elem_t *z, bool entry_dead) {
    zone_db_entry_t *e = zdir_entry(z);
    void (*fn)(void *) = staged_free_cb;
    void *obj = entry_dead ? fold_late_wrap(e, z->name, NULL, z, &fn) : z;      /* (the queries it answered are in no total yet) */
    uint64_t ep = rcu_writer_advance_epoch();
    if (!zone_retire_object(e, obj, fn, ep)) {
        if (!rcu_writer_wait_or_leak(ep, 60000, "a staged zone element")) return;   /* (a reader still has z, and through it e: both are kept) */
        fn(obj);
    }
    if (entry_dead) zone_entry_unref(e);
}

/* a staged element that was never published (the worker could not stage it): the entry is the caller's to free */
void dbreg_staged_free(zdir_elem_t *z) { staged_free_cb(z); }

/* the interned settings of the entry (NULL: none) */
static zone_ext_shared_t *store_entry_settings(const zone_db_entry_t *e) {
    const zone_config_t *dc = atomic_load_explicit(&e->dbcfg, memory_order_acquire);
    return dc && dc->ext_shared ? (zone_ext_shared_t *)dc->ext : NULL;
}

/* What the zone in memory holds for memory-limit: its version, when counted, and the entry's own share (0: no counted version).  The registry's lock does not keep
 * e->rcu.active: a dynamic UPDATE or an install publishes another version under the entry's writer lock only, and the version it replaced is freed once no read
 * section holds the epoch (0.7 review, Gemini F-03).  So the version is read inside a read section of its own, only for the numbers: no pointer to it is kept
 * after the section, and nothing in it sleeps or waits for a grace period (the callers' threads hold their own slots: they are pinned, or a worker in its section). */
static uint64_t version_held_bytes(const zone_db_entry_t *e) {
    rcu_aux_read_lock();
    const zone_version_t *a = atomic_load_explicit(&e->rcu.active, memory_order_acquire);
    const uint64_t bytes = (a && a->counted) ? a->bytes + atomic_load_explicit(&e->fixed_charged, memory_order_relaxed) : 0;
    rcu_aux_read_unlock();
    return bytes;
}

/* The bytes of the zone count in the pinned total (g_stored_pinned, which the hard line and the warning of pinned zones that fill the limit read) when the cache manager never takes it out of memory: a zone
 * with the `cache pin` setting, a zone that one of karidns.conf or a catalog member hides while it is in memory, and a zone that a dynamic UPDATE or a rollback changed (only the memory has the change: it stays until the database's version replaces it).  The charge is the bytes it holds
 * now; it is made again at every transition that changes them (the registration of a version, an UPDATE or a rollback: dbreg_pin_changed(), a change of the pin, a hide or a show) and given back when the element leaves.
 * The secondaries and catalog consumers of the database are not among them: they are never taken out either, and what they hold is zone_bytes_db_sec() (a transfer changes it without this lock);
 * cache_pinned_total() is the sum.
 * With the store, a primary that is in the heap directory (one that the store does not have, dbreg_commit_x()) is counted as one of the store is: the hard line has to leave room for the others beside it; one that is not
 * pinned is counted in g_heap_loose (cache_heap_evict_locked()).  Without the store the walk of the cache manager counts (g_cycle_pinned).  The lock is held. */
static void pin_charge_view_locked(dbreg_zone_t *z, const zone_db_entry_t *e, bool gone) {    /* (the hidden zones: zdir_hide_keeps()) */
    if (!dbdir()) return;
    const bool heap = !(z->kind & ZDIR_K_STORED);
    if (heap && e && (e->source != ZONE_SRC_DB || e->is_secondary)) e = NULL;       /* (a secondary or catalog zone of the database is in memory for good: zone_bytes_db_sec()) */
    uint64_t cb = 0;
    if (e) {
        rcu_aux_read_lock();                                  /* (the version: see version_held_bytes(); nested in the callers that hold a section already) */
        const zone_version_t *cv = atomic_load_explicit(&e->rcu.active, memory_order_acquire);
        cb = (cv && cv->counted ? cv->bytes : 0) + atomic_load_explicit(&e->fixed_charged, memory_order_relaxed);
        rcu_aux_read_unlock();
    }
    const bool pinned = e && (gone || zdir_hide_keeps(z) || (z->flags & ZDIR_F_PIN) || (z->sig_hold & ZDIR_SIG_MEM) || atomic_load_explicit(&e->updated, memory_order_relaxed));
    if (pinned) cb += ixfr_history_bytes(e);      /* (its differences stay with it and are in the resident total: a small zone that changed has more of them than data) */
    const uint32_t np = pinned ? (cb > UINT32_MAX ? UINT32_MAX : (uint32_t)cb) : 0;
    g_stored_pinned = g_stored_pinned - z->pin_charge + np;
    z->pin_charge = np;
    atomic_store_explicit(&g_cache_pinned_bytes, g_stored_pinned, memory_order_relaxed);
    const bool loose = heap && e && !pinned;
    if (loose != z->loose) g_heap_loose += loose ? 1 : (size_t)-1;
    z->loose = loose;
}
static void pin_charge_set_locked(dbreg_zone_t *z, const zone_db_entry_t *e) { pin_charge_view_locked(z, e, false); }
/* The primaries of the heap directory in a view that the configuration has no more (gone), or has again: no snapshot has the view, so dbreg_evict_locked() takes none of them out (a zone of the store leaves through
 * the attach table).  The loader deletes them in time; until then they are pinned.  The lock is held. */
static void pin_charge_heap_view_locked(dbreg_view_t *rv, bool gone) {
    if (!dbdir() || rv->gone == gone) return;
    rv->gone = gone;
    if (gone && g_heap_loose == 0) return;
    burst_yield_t by = BURST_YIELD_INIT;
    for (size_t b = 0; b < rv->nb; b++)
        for (dbreg_zone_t *z = rv->tab[b]; z; z = z->next) {
            burst_yield(&by);
            if (!(z->kind & ZDIR_K_STORED) && zdir_entry(z)) pin_charge_view_locked(z, zdir_entry(z), gone);
        }
}

/* The zone of the entry was changed by a dynamic UPDATE or a rollback (it is pinned from here on) or grew (the entry's writer lock is not held: the registry's lock is taken here). */
void dbreg_pin_changed(zone_db_entry_t *e) {
    if (!e || e->source != ZONE_SRC_DB || !dbdir()) return;
    rcu_aux_read_lock();                                      /* (the version of the entry is read: a writer may publish another one and retire this one meanwhile) */
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(zone_vname(e), false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, e->domain, zdir_name_hash(e->domain)) : NULL;
    if (z && zdir_entry(z) == e) pin_charge_set_locked(z, e);
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    rcu_aux_read_unlock();
}

/* 0.7 signer-wait: hold (or let go of) the version of the zone that is in memory (dns_server_internal.h).  A zone of the store and a zone of the heap directory alike: the store may have no image of it
 * (the scrub or the cleaner found it damaged in COPY mode, a degraded store kept only its record), and then the entry is the only signed version there is. */
static bool signer_holdable_locked(const dbreg_zone_t *z, const zone_db_entry_t *e) {
    return e && e->source == ZONE_SRC_DB && !e->is_secondary && !e->evicted && !z->shadowed && !(z->flags & (ZDIR_F_DELETED | ZDIR_F_GARB)) &&
           atomic_load_explicit(&z->state, memory_order_relaxed) == ZDIR_ST_RESIDENT && atomic_load_explicit(&e->rcu.active, memory_order_acquire) != NULL;
}

bool dbreg_signer_hold(const char *view, const char *name, bool on) {
    bool held = false;
    rcu_aux_read_lock();                                      /* (the version of the entry is read for the pinned total) */
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, name, zdir_name_hash(name)) : NULL;
    zone_db_entry_t *e = z ? zdir_entry(z) : NULL;
    if (z && on) {
        held = signer_holdable_locked(z, e);
        if (held) z->sig_hold |= ZDIR_SIG_MEM;
    } else if (z) {
        z->sig_hold = 0;
    }
    if (z && e) pin_charge_set_locked(z, e);
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    rcu_aux_read_unlock();
    return held;
}

int dbreg_signer_mark(const char *view, const char *name, int64_t source_id, bool keep) {
    int r = 0;
    rcu_aux_read_lock();
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, name, zdir_name_hash(name)) : NULL;
    zone_db_entry_t *e = z ? zdir_entry(z) : NULL;
    if (z && z->source_id == source_id && !(e && e->is_secondary)) {         /* (the loader's claim is checked: the zone of that id, a primary) */
        if (!keep) {
            z->sig_hold = 0;
        } else {
            /* the version in memory is held; a zone that is hidden or on its way out has nothing to keep or to say; else nothing of it is served from memory (out of it, or coming): a fetch reads it */
            r = signer_holdable_locked(z, e) ? ZDIR_SIG_MEM : (z->shadowed || (z->flags & (ZDIR_F_DELETED | ZDIR_F_GARB))) ? 0 : ZDIR_SIG_UNSIGNED;
            if (r && (z->sig_hold & ZDIR_SIG_OLD)) r |= ZDIR_SIG_OLD;      /* (a hold of before this loader, said again: carried over its start) */
            z->sig_hold = (uint8_t)(r & ~ZDIR_SIG_OLD);
        }
        if (e) pin_charge_set_locked(z, e);
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    rcu_aux_read_unlock();
    return r;
}

bool dbreg_signer_unsigned_take(const char *view, const char *name) {
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, name, zdir_name_hash(name)) : NULL;
    const bool was = z && (z->sig_hold & ZDIR_SIG_UNSIGNED);
    if (was) z->sig_hold = 0;
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return was;
}

size_t dbreg_signer_carry(bool end) {
    size_t let_go = 0;
    rcu_aux_read_lock();
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    for (size_t v = 0; v < g_dbreg_nviews; v++) {
        dbreg_view_t *rv = &g_dbreg_views[v];
        for (size_t b = 0; b < rv->nb; b++)
            for (dbreg_zone_t *z = rv->tab[b]; z; z = z->next) {
                if (!z->sig_hold) continue;
                if (!end) {
                    z->sig_hold |= ZDIR_SIG_OLD;                     /* (a hold of an earlier loader: the first batch of this one says it again, or it goes) */
                } else if (z->sig_hold & ZDIR_SIG_OLD) {              /* (held for a loader before this one, which did not say it again: the version is read as it is from now on) */
                    z->sig_hold = 0;
                    let_go++;
                    zone_db_entry_t *e = zdir_entry(z);
                    if (e) pin_charge_set_locked(z, e);
                }
            }
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    rcu_aux_read_unlock();
    return let_go;
}

/* an element of the registry in the LOADING state for a record of the store: a fetch or an attach is on its way (the lock is held).  NULL: out of memory. */
static dbreg_zone_t *store_elem_make_locked(dbreg_view_t *rv, const char *view, const char *name, const dbdir_rec_t *rec) {
    const dbdir_ops_t *ops = dbdir();
    dbreg_zone_t *z = dbreg_add(rv, name, zdir_name_hash(name));
    if (!z) return NULL;
    uint8_t *dg = malloc(32);
    if (!dg) {
        dbreg_unlink(rv, z);
        free(z);
        return NULL;
    }
    memcpy(dg, rec->digest, 32);
    z->digest = dg;
    z->kind |= ZDIR_K_STORED;
    z->zid = rec->zid;
    int sid = ops->view_sid(view);
    z->sview = sid >= 0 ? (uint16_t)sid : 0;
    z->source_id = rec->source_id;
    atomic_store_explicit(&z->serial, rec->serial, memory_order_relaxed);
    z->last_result = DBREG_APPLIED;
    z->flags = (uint16_t)((rec->flags & 0x1 ? ZDIR_F_PRESIGNED : 0) | (rec->flags & 0x2 ? ZDIR_F_ALIAS : 0) | (rec->flags & 0x4 ? ZDIR_F_WILDCARD : 0));
    atomic_store_explicit(&z->state, ZDIR_ST_LOADING, memory_order_release);
    return z;
}

/* (round 3, H3-1) An element of the store is never queued for the index of the heap directory (rv->adds): every way that queues refuses one (dbreg_commit_cold(), dbreg_commit_x(), the catalog's
 * unhide).  Should one be queued all the same (a bug), the ways that free an element of the store do not free it while the queue holds it (the next delta reads the queue): it is marked DELETED (the
 * delta skips it) and freed when the queue is done with (dbreg_pending_drop_view_locked(): retired by the epoch RCU when it has an entry).  true: deferred, the caller frees nothing.  The lock is held. */
static _Atomic uint64_t g_store_queued_defer;
static void store_elem_queued_note(const dbreg_zone_t *z, const char *site) {
    atomic_fetch_add_explicit(&g_store_queued_defer, 1, memory_order_relaxed);
    syslog(LOG_ERR, "[Store] zone '%s': an element of the store is queued for the index of the heap directory (%s; a bug): it is not freed while the queue holds it", z->name, site);
}
static bool store_elem_queued_locked(dbreg_zone_t *z, const char *site) {
    if (!(z->flags & ZDIR_F_QUEUED)) return false;
    z->flags |= ZDIR_F_DELETED;
    store_elem_queued_note(z, site);
    return true;
}

/* an element without an entry that nobody needs leaves the registry (it was never in the attach table or the index: nobody holds it; the lock is held) */
static void store_elem_drop_locked(dbreg_view_t *rv, dbreg_zone_t *z) {
    dbreg_unlink(rv, z);
    if (!store_elem_queued_locked(z, "drop")) store_elem_free_cb(z);
}

/* (round 3 review, Low 1) An element of the store whose zone a new element of the heap directory took over (dbreg_commit_x(): a primary turned secondary or catalog consumer) keeps answering through the
 * attach table until the snapshot that has the new element is published AND the queries that were under way then are over: the zone serves its old data in that window (availability first), not "no such
 * zone".  (A lookup asks the index of the heap directory first and the attach table after it.  One that had asked the index before the new element came, and asked the table after the old one went,
 * found the zone in neither: no answer, or REFUSED.)  The element is out of the registry and marked ZDIR_F_DELETED, so no detach, eviction, image loss, fetch end or delete of the store takes it
 * (they find elements by name in the registry, or refuse a DELETED one they find by id).  It waits in rv->sold: the publication stamps it with its epoch (sold_published_locked(), which cannot
 * fail), and it is retired once no reader is left from before (sold_reap_locked()).  It is retired at once when the zone is deleted (the record id may be given to another zone), when its view
 * leaves and at a reset.  The lock is held. */
static bool sold_has_alias(zdir_elem_t *z) { return entry_has_alias(zdir_entry(z)) || (z->flags & ZDIR_F_ALIAS); }
static void sold_retire_locked(dbreg_view_t *rv, const dbreg_sold_t *s) {
    zdir_elem_t *z = s->z;
    zone_db_entry_t *oe = zdir_entry(z);
    const bool had_alias = sold_has_alias(z), published = s->published;
    atomic_fetch_sub_explicit(published ? &g_sold_waiting : &g_dbreg_pending, 1, memory_order_relaxed);
    uint64_t folded[ZCTR_N];
    fold_entry_locked(rv, z->name, oe, true, folded);                        /* (the queries it answered in the window are counted: the fold and the table leave together) */
    atomic_fetch_add_explicit(&g_gone_queries, folded[ZCTR_QUERIES], memory_order_relaxed);
    if (dbdir()) dbdir()->attach_remove(z);
    if (!store_elem_queued_locked(z, "the replaced element")) store_retire_counted_locked(oe, z->name, folded, z, store_elem_free_cb);
    if (!published) atomic_store_explicit(&g_glue_dirty, true, memory_order_release);      /* (a published one: sold_published_locked() said it) */
    if (had_alias) alias_notify();       /* (after it left the table: a scan that ran while it waited has seen its targets, and only another scan drops those the new element has not) */
}
static bool sold_reserve(dbreg_view_t *rv) {
    if (rv->n_sold < rv->cap_sold) return true;
    const size_t nc = rv->cap_sold ? rv->cap_sold * 2 : 16;
    dbreg_sold_t *na = realloc(rv->sold, nc * sizeof(*na));
    if (!na) return false;
    rv->sold = na;
    rv->cap_sold = nc;
    return true;
}
static void sold_drain_view_locked(dbreg_view_t *rv) {
    for (size_t i = 0; i < rv->n_sold; i++) sold_retire_locked(rv, &rv->sold[i]);
    rv->n_sold = 0;
}
static void sold_drain_locked(void) {
    for (size_t v = 0; v < g_dbreg_nviews; v++) sold_drain_view_locked(&g_dbreg_views[v]);
}
/* the snapshot that has the new elements was published with this epoch: the old ones wait for the readers from before it, and no delta is needed for them any more */
static size_t sold_published_locked(uint64_t epoch) {
    size_t n = 0;
    for (size_t v = 0; v < g_dbreg_nviews; v++) {
        dbreg_view_t *rv = &g_dbreg_views[v];
        for (size_t i = 0; i < rv->n_sold; i++) {
            dbreg_sold_t *s = &rv->sold[i];
            if (s->published) continue;
            s->published = true;
            s->epoch = epoch;
            atomic_store_explicit(&s->z->state, ZDIR_ST_REPLACED, memory_order_release);     /* (the lists of the zones show the new element from here on) */
            atomic_fetch_add_explicit(&g_sold_waiting, 1, memory_order_relaxed);
            atomic_fetch_sub_explicit(&g_dbreg_pending, 1, memory_order_relaxed);
            atomic_store_explicit(&g_glue_dirty, true, memory_order_release);
            if (sold_has_alias(s->z)) alias_notify();
            n++;
        }
    }
    return n;
}
/* retire the ones whose readers are gone; nothing waits here */
static void sold_reap_locked(void) {
    if (atomic_load_explicit(&g_sold_waiting, memory_order_relaxed) == 0) return;
    uint64_t safe = 0, held = UINT64_MAX;
    bool have_safe = false;                                          /* (what the epochs asked about so far said: the elements of one publication ask once) */
    for (size_t v = 0; v < g_dbreg_nviews; v++) {
        dbreg_view_t *rv = &g_dbreg_views[v];
        for (size_t i = 0; i < rv->n_sold;) {
            const dbreg_sold_t *s = &rv->sold[i];
            if (s->published && (!have_safe || s->epoch > safe) && s->epoch < held) {
                if (rcu_writer_is_safe(s->epoch)) {
                    safe = s->epoch;
                    have_safe = true;
                }
                else held = s->epoch;
            }
            if (!s->published || !have_safe || s->epoch > safe) {
                i++;
                continue;
            }
            sold_retire_locked(rv, s);
            rv->sold[i] = rv->sold[--rv->n_sold];
        }
        if (rv->n_sold == 0 && rv->cap_sold > DBREG_QUEUE_KEEP) {
            free(rv->sold);
            rv->sold = NULL;
            rv->cap_sold = 0;
        }
    }
}
/* the periodic call (the control thread's tick, the ingest thread after its batches): no wait, neither for a reader nor for the lock */
void dbreg_sold_reap(void) {
    if (atomic_load_explicit(&g_sold_waiting, memory_order_relaxed) == 0) return;
    if (pthread_mutex_trylock(&g_zone_db_rebuild_lock) != 0) return;
    sold_reap_locked();
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
}
/* the zone `name` was deleted: its waiting element of the store goes now (its record is gone, and the id may be given to another zone) */
static void sold_drop_name_locked(dbreg_view_t *rv, const char *name) {
    if (rv->n_sold == 0) return;
    const uint32_t h = zdir_name_hash(name);
    for (size_t i = 0; i < rv->n_sold;) {
        if (rv->sold[i].z->hash == h && domain_names_match_ci(rv->sold[i].z->name, name)) {
            sold_retire_locked(rv, &rv->sold[i]);
            rv->sold[i] = rv->sold[--rv->n_sold];
        } else {
            i++;
        }
    }
}

/* What the commit of an attach leaves for after the registry's lock is released (the commit does not release it for a caller that holds it: `locked`). */
typedef struct {
    bool err_sink;                /* the text of the zone is forgotten in the file ring: dbreg_err_sink_clear(err_zid) */
    uint32_t err_zid;
    bool peak;                    /* the peak of memory-limit is noted (cache_peak_note()) */
} commit_post_t;
static void commit_post_run(const commit_post_t *p) {
    if (p->err_sink) dbreg_err_sink_clear(p->err_zid);
    if (p->peak) cache_peak_note();
}

/* an element of the heap directory that knows a version and has no data in memory (the lock is held) */
static bool heap_elem_out(const dbreg_zone_t *z) { return !(z->kind & ZDIR_K_STORED) && !zdir_entry(z) && dbreg_zone_known(z); }

/* An element of the heap directory leaves the registry (the lock is held; room in rv->removes was made if it is in the index or waits for it): it answers until the delta that takes it out of the index is
 * published, as that of a zone that is deleted does (dbreg_delete()). */
static void heap_elem_leave_locked(dbreg_view_t *rv, const char *view, dbreg_zone_t *z) {
    const zone_db_entry_t *e = zdir_entry(z);
    const bool defer = (z->flags & ZDIR_F_QUEUED) || zdir_lookup(dbreg_active_dir_locked(view), z->name) == z;
    if (e) atomic_fetch_add_explicit(&g_gone_queries, zone_ctr_get(e, ZCTR_QUERIES), memory_order_relaxed);
    dbreg_unlink(rv, z);
    z->flags |= ZDIR_F_DELETED;
    if (defer) {
        rv->removes[rv->n_removes++] = z;
        atomic_fetch_add_explicit(&g_dbreg_pending, 1, memory_order_relaxed);
    } else {
        garb_elem(&g_garb, z);
    }
}

/* The store did not take the version, and has none of the zone, only its record (no image, and not the memory of a secondary): the zone can leave memory, its next query and the scan read it from the database
 * (dns_db_ingest.c again_run()).  No lock of the registry is held. */
static bool store_record_only(const dbdir_ops_t *ops, const char *view, const char *name, int64_t source_id, dbdir_rec_t *r) {
    return ops->rec_get(view, name, r) && r->state == 1 /* STORE_STATE_KNOWN */ && !(r->flags & STORE_F_NONSTORE) && (r->source_id == source_id || r->source_id == 0 || source_id == 0);
}

/* The commit of an install or an attach of a store zone.  -2: the store did not take the zone (the caller registers it as a zone of the heap directory); -1 as dbreg_commit().
 * `*cold`: the zone was written to the store and is not kept in memory (the entry is freed here: a first fill that is over the limit).
 * locked: the caller holds the registry's lock, keeps it when this returns, and calls commit_post_run(post) after it has released it (an attach: dbreg_attach_store(), dbreg_attach_store_n()). */
/* why the store does not have the version of this thread's last dbreg_commit() of a primary (dbreg_commit_put_err()) */
static _Thread_local int t_commit_put_err;
#ifdef KARIDNS_UNIT_TEST
_Atomic int dbreg_test_store_nomem;
#define COMMIT_STORE_NOMEM() (atomic_load_explicit(&dbreg_test_store_nomem, memory_order_relaxed) > 0 && atomic_fetch_sub_explicit(&dbreg_test_store_nomem, 1, memory_order_relaxed) > 0)
#else
#define COMMIT_STORE_NOMEM() false
#endif
/* A disk that takes not even the record of a changed zone: the record keeps the serial of the version before, and each time the zone has left memory and is read again the same version looks like a change.  The serial
 * that was announced (or first served) for such a record is kept here, so that the secondaries are told once for each version.  One row a zone whose record could not be written.  It goes when a version of the zone is
 * written or its record is deleted (by the registry; a row that stays for a record that went another way has another hash than the next zone of the id), and is of no use once the record has another serial.
 * The table has at most REC_TOLD_MAX rows (1 MB, and no doubling moves more than half of that under the lock).  A zone that finds no place has a bit, by the id of its record: something was announced for it, not known
 * what.  Its next version is then a change whatever its serial is: a NOTIFY too many, never one too few.  The registry lock is held. */
#define REC_TOLD_MAX 32768
typedef struct { uint32_t zid1, hash, rec, serial; } rec_told_t;      /* zid1: the id of the record + 1, 0: free */
static struct { rec_told_t *t; uint32_t n, cap; } g_rec_told;         /* open addressing, cap a power of 2, at most half full */
static struct { uint64_t *w; size_t nw; uint32_t n; bool all; } g_rec_lost;      /* the zones without a place (all: no memory for the bit of one: every zone, until the server starts again) */
#ifdef KARIDNS_UNIT_TEST
_Atomic uint32_t dbreg_test_rec_told_max;
_Atomic int dbreg_test_rec_told_nomem;
/* (a function in both builds, not a macro: the functions that call it are then the same code for the coverage) */
static bool rec_told_nomem(void) {
    return atomic_load_explicit(&dbreg_test_rec_told_nomem, memory_order_relaxed) > 0 && atomic_fetch_sub_explicit(&dbreg_test_rec_told_nomem, 1, memory_order_relaxed) > 0;
}
void dbreg_test_rec_told(uint32_t *rows, uint32_t *lost) {
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    *rows = g_rec_told.n;
    *lost = g_rec_lost.n;
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
}
#else
static inline bool rec_told_nomem(void) { return false; }
#endif
static uint32_t rec_told_max(void) {
#ifdef KARIDNS_UNIT_TEST
    const uint32_t t = atomic_load_explicit(&dbreg_test_rec_told_max, memory_order_relaxed);
    if (t) return t;
#endif
    return REC_TOLD_MAX;
}
static bool rec_lost_locked(uint32_t zid) {
    return g_rec_lost.all || ((size_t)zid / 64 < g_rec_lost.nw && (g_rec_lost.w[zid / 64] >> (zid % 64) & 1));
}
static void rec_lost_set_locked(uint32_t zid) {
    if (rec_lost_locked(zid)) return;
    const size_t i = (size_t)zid / 64;
    if (i >= g_rec_lost.nw) {
        size_t nw = g_rec_lost.nw ? g_rec_lost.nw : 128;
        while (nw <= i) nw *= 2;
        uint64_t *const w = rec_told_nomem() ? NULL : realloc(g_rec_lost.w, nw * sizeof(*w));
        if (!w) {
            g_rec_lost.all = true;
            return;
        }
        memset(w + g_rec_lost.nw, 0, (nw - g_rec_lost.nw) * sizeof(*w));
        g_rec_lost.w = w;
        g_rec_lost.nw = nw;
    }
    g_rec_lost.w[i] |= UINT64_C(1) << (zid % 64);
    g_rec_lost.n++;
}
static void rec_lost_clear_locked(uint32_t zid) {
    const size_t i = (size_t)zid / 64;
    if (g_rec_lost.n == 0 || i >= g_rec_lost.nw || !(g_rec_lost.w[i] >> (zid % 64) & 1)) return;
    g_rec_lost.w[i] &= ~(UINT64_C(1) << (zid % 64));
    g_rec_lost.n--;
}
static uint32_t rec_told_slot(uint32_t zid) {
    uint32_t i = (zid * 2654435761u) & (g_rec_told.cap - 1);
    while (g_rec_told.t[i].zid1 && g_rec_told.t[i].zid1 != zid + 1) i = (i + 1) & (g_rec_told.cap - 1);
    return i;
}
/* was a version of the zone served or announced that its record (serial rec) does not have?  *known: *serial is its serial */
static bool rec_told_get_locked(uint32_t zid, uint32_t hash, uint32_t rec, uint32_t *serial, bool *known) {
    *known = false;
    if (g_rec_told.n) {
        const rec_told_t *r = &g_rec_told.t[rec_told_slot(zid)];
        if (r->zid1 && r->hash == hash && r->rec == rec) {
            *serial = r->serial;
            *known = true;
            return true;
        }
    }
    return rec_lost_locked(zid);
}
static void rec_told_set_locked(uint32_t zid, uint32_t hash, uint32_t rec, uint32_t serial) {
    rec_told_t *r = g_rec_told.cap ? &g_rec_told.t[rec_told_slot(zid)] : NULL;
    if (!r || !r->zid1) {                                      /* a new row */
        bool room = g_rec_told.n < rec_told_max();
        if (room && (g_rec_told.n + 1) * 2 > g_rec_told.cap) {
            const uint32_t oc = g_rec_told.cap, nc = oc ? oc * 2 : 64;
            rec_told_t *const ot = g_rec_told.t, *const nt = rec_told_nomem() ? NULL : calloc(nc, sizeof(*nt));
            room = nt != NULL;
            if (nt) {
                g_rec_told.t = nt;
                g_rec_told.cap = nc;
                for (uint32_t i = 0; i < oc; i++)
                    if (ot[i].zid1) nt[rec_told_slot(ot[i].zid1 - 1)] = ot[i];
                free(ot);
            }
        }
        if (!room) {
            rec_lost_set_locked(zid);
            return;
        }
        r = &g_rec_told.t[rec_told_slot(zid)];
        g_rec_told.n++;
    }
    *r = (rec_told_t){ zid + 1, hash, rec, serial };
    rec_lost_clear_locked(zid);
}
static void rec_told_drop_locked(uint32_t zid) {
    rec_lost_clear_locked(zid);
    if (g_rec_told.n == 0) return;
    uint32_t i = rec_told_slot(zid);
    if (!g_rec_told.t[i].zid1) return;
    g_rec_told.n--;
    for (uint32_t k = i;;) {                                   /* (the rows after it that could not stand where they are with the place free move up) */
        k = (k + 1) & (g_rec_told.cap - 1);
        if (!g_rec_told.t[k].zid1) break;
        const uint32_t home = ((g_rec_told.t[k].zid1 - 1) * 2654435761u) & (g_rec_told.cap - 1);
        if (((k - home) & (g_rec_told.cap - 1)) < ((k - i) & (g_rec_told.cap - 1))) continue;
        g_rec_told.t[i] = g_rec_told.t[k];
        i = k;
    }
    g_rec_told.t[i].zid1 = 0;
}

#ifdef KARIDNS_UNIT_TEST
int dbreg_test_told(int op, uint32_t zid, uint32_t hash, uint32_t rec, uint32_t *serial) {
    bool known = false, r = false;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    if (op == 0) r = rec_told_get_locked(zid, hash, rec, serial, &known);
    else if (op == 1) rec_told_set_locked(zid, hash, rec, *serial);
    else rec_told_drop_locked(zid);
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return known ? 1 : r ? 2 : 0;
}
#endif

/* the two moments of a commit in which a query may bring the zone into memory: 0: before its record is read and written (the version of before), 1: after that and before the registry's lock (the new one) */
#ifdef KARIDNS_UNIT_TEST
void (*_Atomic dbreg_test_commit_window_hook)(int where, const char *view, const char *name);
static void commit_window(int where, const char *view, const char *name) {
    void (*h)(int, const char *, const char *) = atomic_load_explicit(&dbreg_test_commit_window_hook, memory_order_acquire);
    if (h) h(where, view, name);
}
#elif defined(KARIDNS_TEST_EVICT)
static void commit_window(int where, const char *view, const char *name) {      /* (KARIDNS_TEST_COMMIT_WINDOW=<0 or 1>:<ms>:<zone>[,...]: the moment lasts so long for this zone) */
    (void)view;
    int w = 0, ms = 0;
    char zn[256];
    const char *e = getenv("KARIDNS_TEST_COMMIT_WINDOW");
    for (; e; e = strchr(e, ',') ? strchr(e, ',') + 1 : NULL)
        if (sscanf(e, "%d:%d:%255[^,]", &w, &ms, zn) == 3 && w == where && ms > 0 && ms <= 60000 && strcasecmp(zn, name) == 0) break;
    if (!e) return;
    syslog(LOG_INFO, "[DB] test: the commit of zone '%s' waits for %d ms (moment %d)", name, ms, where);
    const struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}
#else
#define commit_window(where, view, name) ((void)0)
#endif
static void notify_owed_attached_locked(const char *view, const dbreg_zone_t *z, zone_db_entry_t *e);
static int dbreg_commit_store(const char *view, const char *name, zone_db_entry_t *entry, bool created, int64_t source_id, uint32_t serial, const uint8_t digest[32],
                              bool *shadowed, const dbreg_attach_info_t *offered, bool locked, const cfg_look_t *look_in, commit_post_t *post) {
    const dbdir_ops_t *ops = dbdir();
    const cfg_look_t look = locked ? *look_in : dbreg_config_look(view, name);       /* (the configuration is looked at before the lock; what it says is judged under it) */
    uint32_t zid = ZREF_NOZID;
    dbdir_rec_t prev;
    bool had_rec = false, has_prev = false;
    bool pin_keep = false;        /* the store could not take the new version of a zone that is in memory: the zone is pinned (it must not be taken out of memory while its record is the old version) */
    bool have_lock = false;
    bool rec_stuck = false;       /* the record could not be written either: it has the serial of the version before */
    int pin_fail_err = 0;
    if (!offered) {
        if (created) commit_window(0, view, name);
        has_prev = ops->rec_get(view, name, &prev);
        had_rec = has_prev && (prev.state == 2 /* STORE_STATE_STORED */ || prev.serial != 0);      /* (a record of the reconcile that no version came for yet is no version: a first fill is no change, no NOTIFY) */
        int pr = ops->put(view, name, entry, source_id, serial, digest, ops->settings_id(store_entry_settings(entry)), &zid);
        t_commit_put_err = pr;
        if (pr != 0) {
            dbdir_rec_t kr;
            const bool record_only = store_record_only(ops, view, name, source_id, &kr);
            rec_stuck = record_only && has_prev && kr.serial == prev.serial && kr.serial != serial;
            pthread_mutex_lock(&g_zone_db_rebuild_lock);
            dbreg_view_t *prv = dbreg_view_get(view, false);
            dbreg_zone_t *pz = prv ? dbreg_find(prv, name, zdir_name_hash(name)) : NULL;
            const bool resident_stored = pz && (pz->kind & ZDIR_K_STORED) && zdir_entry(pz) != NULL;
            if (!created || resident_stored) {    /* the zone is in memory (in-place update or replacing a resident stored element) and the store could not take its new version: it stays a stored element, pinned when the store has an older version */
                if (!record_only) {
                    if (pz && (pz->kind & ZDIR_K_STORED)) pz->flags |= ZDIR_F_PIN;
                    pin_keep = true;
                    pin_fail_err = pr;
                }
                have_lock = true;
            } else if (record_only && !(pz && zdir_entry(pz))) {
                /* a version that is not in memory yet, of a zone the store has only the record of: an element of the store, as that of a zone that a full store kept without an image (put 0): the cache
                 * manager and the room on demand take it out as any other.  (Not for a zone that is in memory as one of the heap directory, a secondary: dbreg_commit_x()) */
                zid = kr.zid;
                have_lock = true;
            } else if (pr == -ENOSPC && has_prev && prev.state == 2 /* STORE_STATE_STORED */ && !(pz && !zdir_entry(pz) && atomic_load_explicit(&pz->state, memory_order_relaxed) == ZDIR_ST_LOADING)) {
                /* a full store, and the zone is not in memory: its record has the older version, which goes on answering, and the body is asked for again when there is room (the record is STALE).  The new
                 * version would have to stay in memory until then, for each zone that changes.  (LOADING: queries wait for this body, the stored image could not be used: the version is served from memory) */
                if (pz) pz->flags &= (uint16_t)~ZDIR_F_BUSY;
                pthread_mutex_unlock(&g_zone_db_rebuild_lock);
                return DBREG_COMMIT_KEPT;
            } else {
                pthread_mutex_unlock(&g_zone_db_rebuild_lock);
                return -2;
            }
        }
    }
    if (created && !offered && !have_lock) commit_window(1, view, name);
    int rc = -1;
    bool err_sink = false;                                  /* the text of the zone is forgotten in the file ring too: after the lock (dbreg_err_forget()) */
    uint32_t err_zid = ZREF_NOZID;
    if (!locked && !have_lock) pthread_mutex_lock(&g_zone_db_rebuild_lock);       /* (locked: the caller holds it, and has made the element of the zone: dbreg_attach_store()) */
    const bool sh_cfg = dbreg_config_hides_locked(&look, view, name);
    const uint8_t held_by = sh_cfg || view_database_none(view) ? DBREG_SH_NONE : dbreg_holder_locked(view, name);      /* (an old record of such a view does not take the name back: dbreg_own_zone()) */
    const bool sh = sh_cfg || held_by;
    dbreg_view_t *rv = dbreg_view_get(view, true);
    if (!rv) goto out;
    const uint32_t h = zdir_name_hash(name);
    dbreg_zone_t *z = dbreg_find(rv, name, h);
    if (offered) {
        if (!z || !(z->kind & ZDIR_K_STORED) || !dbreg_offered_still_locked(z, offered)) goto out;      /* (a summary, a delete or a new version came after the record was read; nothing is changed) */
        zid = z->zid;
    }
    /* a secondary (or catalog consumer) of the database that becomes a primary: it is a zone of the heap directory, the primary is one of the store.  The primary gets an element of its own; the secondary's
     * leaves the registry once nothing below can fail, and answers until the delta (a lookup asks the heap directory first). */
    dbreg_zone_t *heap = NULL;
    /* (or a primary that the store did not take at first and that has left memory since: its element has no data, the version is one of the store now) */
    const bool heap_out = z && created && !offered && heap_elem_out(z);
    if (heap_out || (z && created && !offered && !(z->kind & ZDIR_K_STORED) && dbreg_entry_is_db_secondary(zdir_entry(z)))) {
        z->flags &= (uint16_t)~ZDIR_F_BUSY;
        if (!dbreg_queue_reserve(&rv->removes, rv->n_removes, &rv->cap_removes)) goto out;      /* (room was made before the put, dbreg_commit_x(): only another delete in between can have taken it) */
        heap = z;
        z = NULL;
    }
    if (zid == ZREF_NOZID && z && (z->kind & ZDIR_K_STORED)) zid = z->zid;        /* (the put failed above and the zone is in memory: the old record's id) */
    bool fresh = false;
    if (!z) {
        if (!(z = dbreg_add(rv, name, h))) goto out;
        fresh = true;
    }
    z->flags &= (uint16_t)~ZDIR_F_BUSY;                           /* the install that marked it (dbreg_lookup_entry_busy()) is over; the lock is held */
    zone_db_entry_t *cur = zdir_entry(z);
    if (!created && cur != entry) {
        syslog(LOG_ERR, "[DB] zone %s (view '%s'): the entry that was updated is no longer the zone's; the new version is not served", name, view);
        if (fresh) store_elem_drop_locked(rv, z);
        goto out;
    }
    const bool replace = created && cur && cur != entry;
    uint8_t *new_digest = NULL;
    if (!z->digest && (COMMIT_STORE_NOMEM() || !(new_digest = malloc(32)))) {
        if (fresh) store_elem_drop_locked(rv, z);
        goto out;
    }
    if (new_digest) z->digest = new_digest;
    /* what the zone was before: a record of the store with another serial (it was out of memory and changed: the NOTIFY is due) */
    uint32_t told = 0;
    bool told_known = false;
    const bool was_told = !offered && has_prev && rec_told_get_locked(prev.zid, h, prev.serial, &told, &told_known);      /* (the record is that of an older version than the one that was served last) */
    uint32_t sec_serial = 0;
    const bool was_sec = heap && db_secondary_serial(zdir_entry(heap), &sec_serial);      /* (the record of a secondary has no version) */
    const bool had_version = cur != NULL || had_rec || was_told || was_sec || (heap_out && heap->last_result == DBREG_APPLIED) || (!fresh && z->digest && z->last_result == DBREG_APPLIED && (z->kind & ZDIR_K_STORED) && zdir_serial(z) != 0);      /* (an element made for a fetch has what the record says: a record that no version came for has the serial 0) */
    /* A new entry is made for a zone that was not in memory: the version of before is that of its record, as it was before the write above, and the change is told for it.  What is in memory now says nothing of it:
     * a query may have attached the zone since, from the record of before the write (the old version) or of after it (this one); looked at instead of the record, both lost the NOTIFY (0.7.0 to 0.7.2) */
    const bool by_rec = created && !offered && (had_rec || was_told);
    const uint32_t old_serial = cur && !by_rec ? zdir_serial(z) : was_sec ? sec_serial : told_known ? told : had_rec ? prev.serial : zdir_serial(heap_out ? heap : z);
    /* the first fill over the limit: the zone is in the store and is not attached (its data would only be taken out again) */
    const uint8_t cm = store_entry_settings(entry) ? store_entry_settings(entry)->ext.cache_mode : 0;
    const bool cold = !offered && created && t_commit_put_err == 0 && !cur && !heap && !had_rec && !was_told && !sh && cm != 1 && dbreg_cache_limit() && dbreg_cache_over_high(0);      /* (a version that the store did not take is in memory alone: a query may wait for it) */
    if (cold) {
        if (fresh) store_elem_drop_locked(rv, z);
        else if (z->kind & ZDIR_K_STORED) store_elem_drop_locked(rv, z);      /* (a leftover element of an earlier fetch or attach) */
        if (has_prev) rec_told_drop_locked(prev.zid);
        pthread_mutex_unlock(&g_zone_db_rebuild_lock);
        free_zone_db_entry(entry);                                /* never reachable: its version leaves the resident total */
        if (shadowed) *shadowed = sh_cfg;
        return 0;
    }
    /* The attach table's room is made before anything is changed.  After the entry is stored in the element and the old one retired, a failure here would send the caller to free the entry that the element
     * (reachable through the registry and the attach table) holds: a use after free. */
    const bool in_table = !sh || (!held_by && dbreg_config_hidden_by_locked(view) == DBREG_SH_VIEW);      /* (a zone that "database none;" hides is in the table too: no lookup of the view gets there, and memory-limit finds it) */
    if (in_table && !ops->attach_reserve(1)) {
        syslog(LOG_ERR, "[Store] zone '%s' (view '%s'): no memory for the table of attached zones; the version is not registered (the zone keeps what it had)", name, view);
        if (fresh) store_elem_drop_locked(rv, z);
        goto out;
    }
    if ((z->kind & ZDIR_K_STORED) && z->zid != zid && cur) ops->attach_remove(z);       /* (the record has another id now) */
    /* An element in the attach table is read by the lookups with no lock (dir_find(): sview, klen, name), so what is the same is not written again.  kind and sview are other values only before the element is
     * published: attach_put() comes at the end of this function, after both are set; the id of a view in the store never changes or goes (store_view_add()), and an element stays in the registry of its view.
     * zid is another one when the zone has a new record: the element was taken out of the table above, and the lookups know the id from the index. */
    if (!(z->kind & ZDIR_K_STORED)) z->kind |= ZDIR_K_STORED;
    if (z->zid != zid) __atomic_store_n(&z->zid, zid, __ATOMIC_RELAXED);        /* (the thread that makes a bigger attach table reads the zone ids with no lock) */
    {
        const int sid = ops->view_sid(view);                 /* (-1: the store is closing; the element keeps what it has) */
        if (sid >= 0 && z->sview != (uint16_t)sid) z->sview = (uint16_t)sid;
    }
    const bool alias_touch = created && (entry_has_alias(entry) || entry_has_alias(cur));
    if (created) {
        atomic_store_explicit(&z->entry, entry, memory_order_release);       /* the initial reference of the entry is the registry's */
        if (replace) {
            uint64_t folded[ZCTR_N];
            fold_entry_locked(rv, z->name, cur, true, folded);                           /* (the new entry counts from 0: the totals of the view keep what the old one answered) */
            atomic_fetch_add_explicit(&g_gone_queries, folded[ZCTR_QUERIES], memory_order_relaxed);
            store_retire_counted_locked(cur, z->name, folded, &g_noop_obj, noop_free_cb);              /* (a reader may hold the old entry: the retire stack frees it after the grace period) */
        }
    }
    z->source_id = source_id;
    zdir_set_serial_locked(z, serial);
    z->flags &= (uint16_t)~ZDIR_F_NOAPEX;
    memcpy(z->digest, digest, 32);
    z->rec_newer = false;
    z->last_result = DBREG_APPLIED;
    z->shadowed = sh;
    z->shadow_by = sh_cfg ? dbreg_config_hidden_by_locked(view) : held_by;
    if (created) {
        z->flags &= (uint16_t)~(ZDIR_F_EVICT_NEXT | ZDIR_F_XFRLOAD | ZDIR_F_BGLOAD);
        z->qseen = 0;
        z->t_load = (uint32_t)dns_mono_ms();
        z->t_age = z->t_load;
    }
    zdir_elem_sync(z, entry);
    if (heap) {
        sold_drop_name_locked(rv, name);                     /* (the element of the store from before the zone was a secondary, when the delta of that change has not been published: it has the same zone id) */
        heap_elem_leave_locked(rv, view, heap);
    }
    if (pin_keep) z->flags |= ZDIR_F_PIN;                    /* (zdir_elem_sync() makes the flags again, from the entry and its settings: the pin of the failed put is not among them) */
    pin_charge_set_locked(z, entry);
    if (in_table) {
        if (!ops->attach_put(z)) syslog(LOG_ERR, "[Store] zone '%s' (view '%s'): the table of attached zones could not take the zone after it had made room (a bug)", name, view);       /* (room was made above: the entry is the element's now and must stay) */
    } else {
        ops->attach_remove(z);                                     /* hidden by a zone of karidns.conf or a catalog member: not reachable through the store */
    }
    if (created) zone_glue_note_arrival(view, name);
    if (alias_touch) alias_notify();
    if ((z->flags & ZDIR_F_NOTIFY_DUE) || (created && (!cur || by_rec) && had_version && (old_serial != serial || (was_told && !told_known)) && !sh)) (void)nrn_queue_locked(z, rv->name);
    if (!offered && has_prev) {
        if (!rec_stuck) rec_told_drop_locked(prev.zid);
        else if (!sh) rec_told_set_locked(prev.zid, h, prev.serial, serial);
    }
    if (z->flags & ZDIR_F_EVICT_NEXT) cache_note_next(z);
    if (held_by) dbreg_holder_yields_locked(rv, held_by);
    if (offered) notify_owed_attached_locked(view, z, entry);
    if (offered && offered->bg) mark_loaded_locked(z, true);          /* (nobody waits for this zone: it goes first when memory-limit needs room) */
    if (!(offered && (offered->flags & STORE_F_REJECTED_NEW))) err_sink = dbreg_err_forget(rv->name, z->name);      /* (an attach of the good version, and the newer one that was refused is still the database's: its reason stays) */
    err_zid = (z->kind & ZDIR_K_STORED) ? z->zid : ZREF_NOZID;
    rc = 0;
out:
    if (rc != 0 && locked && rv) {                          /* (the attach made the element: it is not kept when the commit did not take it) */
        dbreg_zone_t *dz = dbreg_find(rv, name, zdir_name_hash(name));
        if (dz && (dz->kind & ZDIR_K_STORED) && !zdir_entry(dz) && atomic_load_explicit(&dz->state, memory_order_relaxed) == ZDIR_ST_LOADING) store_elem_drop_locked(rv, dz);
    }
    if (locked) {                                                    /* (the caller releases the lock, after the hook of the staged element: att_unlock()) */
        if (shadowed) *shadowed = sh_cfg;
        post->err_sink = err_sink;
        post->err_zid = err_zid;
        post->peak = created && atomic_load_explicit(&g_cache_limit, memory_order_relaxed);
        return rc;
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    if (pin_keep && pin_fail_err != -ECANCELED && pin_fail_err != -ENOSPC)       /* (a full store refuses every zone that changes: said once a minute, by the store and by the list of the versions that wait) */
        syslog(LOG_ERR, "[Store] (store.write) zone '%s' (view '%s'): the store could not take the new version (%s); it is served from memory and kept there",
               name, view, strerror(pin_fail_err < 0 ? -pin_fail_err : pin_fail_err));
    if (err_sink) dbreg_err_sink_clear(err_zid);
    if (shadowed) *shadowed = sh_cfg;                                 /* (behind a catalog member it is hidden until the next delta only) */
    if (created && atomic_load_explicit(&g_cache_limit, memory_order_relaxed)) cache_peak_note();
    return rc;
}

#ifdef KARIDNS_UNIT_TEST
void (*dbreg_test_store_fallback_hook)(const char *view, const char *name);
#endif

/* (round 3, EXTRA-1) The entry of the zone that a new entry replaces is closed to UPDATEs as an eviction closes it (evicted, under its writer lock, so that an UPDATE that waited for the lock is
 * told to try again instead of changing an entry that goes).  expect: the publication order (zone_publish_ex(): the value of one global counter, never given twice) of the version the new entry was given a copy of
 * (dbreg_commit_handover(); 0: no check); the old entry must still have it, or an UPDATE came after the copy and the commit is refused (DBREG_COMMIT_BUSY: the caller copies again).  (Review L4: not
 * the address of the version; one that an UPDATE and its grace period freed could come back as the address of the next, and the check would pass.)  false: its writer lock is held (an UPDATE, a
 * transfer, a settings change) or it changed: not now. */
static bool commit_close_old(zone_db_entry_t *oe, uint64_t expect) {
    if (pthread_mutex_trylock(&oe->writer_lock) != 0) return false;
    if (expect && atomic_load_explicit(&oe->publish_order, memory_order_seq_cst) != expect) {
        pthread_mutex_unlock(&oe->writer_lock);
        return false;
    }
    oe->evicted = true;
    pthread_mutex_unlock(&oe->writer_lock);
    return true;
}

#ifdef KARIDNS_UNIT_TEST
_Atomic int dbreg_test_commit_nomem;
#define COMMIT_NOMEM() (atomic_load_explicit(&dbreg_test_commit_nomem, memory_order_relaxed) > 0 && atomic_fetch_sub_explicit(&dbreg_test_commit_nomem, 1, memory_order_relaxed) > 0)
#else
#define COMMIT_NOMEM() false
#endif
static int dbreg_commit_x(const char *view, const char *name, zone_db_entry_t *entry, bool created, int64_t source_id,
                          uint32_t serial, const uint8_t digest[32], bool *shadowed, const zone_db_entry_t *handover, uint64_t expect) {
    bool store_retried = false, sec_before = false;
    t_commit_put_err = 0;
retry_store:
    if (dbdir() && store_zone_entry(entry)) {
        /* the zone goes to the store unless a zone of the heap directory has this name already (one that the store could not take earlier): that one stays as it is, while it is in memory */
        bool legacy = false, was_sec = false, was_out = false, room = true;
        pthread_mutex_lock(&g_zone_db_rebuild_lock);
        dbreg_view_t *lrv = dbreg_view_get(view, false);
        dbreg_zone_t *lz = lrv ? dbreg_find(lrv, name, zdir_name_hash(name)) : NULL;
        /* (a secondary of the database is in the heap directory because it is one: the primary it becomes goes to the store, and the secondary's element leaves, dbreg_commit_store()) */
        was_sec = created && lz && !(lz->kind & ZDIR_K_STORED) && dbreg_entry_is_db_secondary(zdir_entry(lz));
        was_out = created && lz && heap_elem_out(lz);               /* (it has left memory since: there is nothing that could stay, and a version that went to memory again might leave it before it is written) */
        if (was_sec || was_out) room = dbreg_queue_reserve(&lrv->removes, lrv->n_removes, &lrv->cap_removes);
        legacy = lz && !(lz->kind & ZDIR_K_STORED) && dbreg_zone_known(lz) && !was_sec && !was_out;
        sec_before = sec_before || was_sec;
        if (!room) lz->flags &= (uint16_t)~ZDIR_F_BUSY;
        pthread_mutex_unlock(&g_zone_db_rebuild_lock);
        if (!room) return -1;                                       /* (nothing changed: the secondary goes on) */
        if (legacy) t_commit_put_err = -EAGAIN;                     /* (an update in place of a zone that is not one of the store yet: dbreg_store_again() makes it one) */
        if (!legacy) {
            int sr = dbreg_commit_store(view, name, entry, created, source_id, serial, digest, shadowed, NULL, false, NULL, NULL);
            if (sr == 0 && was_sec) {
                dbdir_rec_t nr;
                if (t_commit_put_err == 0 && dbdir()->rec_get(view, name, &nr) && nr.state == 2 /* STORE_STATE_STORED */ && !(nr.flags & STORE_F_NONSTORE)) {
                    dbreg_db_secondary_gone();                       /* (the GC of its copy: the primary is stored) */
                } else {                                             /* (a full store kept the record without the image: the new version is in memory alone, and stays there until it is written, dbreg_store_again()) */
                    if (t_commit_put_err == 0) t_commit_put_err = -ENOSPC;
                    pthread_mutex_lock(&g_zone_db_rebuild_lock);
                    dbreg_view_t *pv = dbreg_view_get(view, false);
                    dbreg_zone_t *pz = pv ? dbreg_find(pv, name, zdir_name_hash(name)) : NULL;
                    if (pz && (pz->kind & ZDIR_K_STORED) && zdir_entry(pz) == entry) {
                        pz->flags |= ZDIR_F_PIN;
                        pin_charge_set_locked(pz, entry);
                    }
                    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
                }
            }
            if (sr != -2) return sr;
#ifdef KARIDNS_UNIT_TEST
            if (dbreg_test_store_fallback_hook) dbreg_test_store_fallback_hook(view, name);       /* (the window before the lock below: an attach or a detach of a test) */
#endif
        }
    }
    const cfg_look_t look = dbreg_config_look(view, name);
    /* The store did not take the version and has no older one: only the zone's record (an update in place of a zone that is in the heap directory since before it had one; else dbreg_commit_store() took it), or not
     * even that (a disk that took no record either, a name that another domain has there).  The zone can leave memory, as the root zone can, which the store cannot hold: the next query reads it from the database. */
    dbdir_rec_t kr;
    const bool kr_ok = t_commit_put_err != 0 && !sec_before && dbdir() && dbdir()->rec_get(view, name, &kr);
    const bool no_older = t_commit_put_err != 0 && !sec_before && dbdir() && (kr_ok ? kr.state == 1 /* STORE_STATE_KNOWN */ && !(kr.flags & STORE_F_NONSTORE) : created);
    const bool rec_older = kr_ok && kr.state == 2 /* STORE_STATE_STORED */ && !(kr.flags & STORE_F_NONSTORE) && kr.serial != serial;      /* (the zone answered from that record until now) */
    int rc = -1;
    zdir_gent_t *gent = NULL;
    bool gone_sec = false;                                          /* (0.7 P3: a database secondary is replaced: the GC of its copy, after the lock) */
    bool err_sink = false;
    uint32_t err_zid = 0xFFFFFFFFu;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    const bool sh_cfg = dbreg_config_hides_locked(&look, view, name);
    const uint8_t held_by = sh_cfg ? DBREG_SH_NONE : dbreg_holder_locked(view, name);
    bool sh = sh_cfg || held_by;
    dbreg_view_t *rv = dbreg_view_get(view, true);
    if (!rv) goto out;
    uint32_t h = zdir_name_hash(name);
    dbreg_zone_t *z = dbreg_find(rv, name, h);
    const dbdir_ops_t *dops = dbdir();
    if (z && created && dops && store_zone_entry(entry) && (z->kind & ZDIR_K_STORED) && zdir_entry(z) != NULL && !store_retried) {
        /* A concurrent attach made the stored element resident after dbreg_commit_store() returned -2: re-enter the store path so the resident stored element is pinned instead of entering the heap index. */
        pthread_mutex_unlock(&g_zone_db_rebuild_lock);
        store_retried = true;
        goto retry_store;
    }
    if (z && created && (z->kind & ZDIR_K_STORED) && !zdir_entry(z)) {
        /* An element of the store with no entry (the one a fetch made for the zone's record, store_elem_make_locked(): LOADING; or one a rejection left) when the store did not take the new
         * version (dbreg_commit_store() -2) or the new entry is not one the store keeps: it is never in the index of the heap directory, so reused here the zone would be served only until
         * the next full rebuild of the index left it out, while the registry still called it resident (and, round 3 H3-1, it would be queued in rv->adds, where a drop of the store frees
         * it).  It goes (nobody holds an element with no entry: store_elem_drop_locked()), and the zone is registered as a zone of the heap directory.  An element of the store is never
         * reused by the heap directory: one that cannot go (in the attach table, deleted, queued: a bug) refuses the commit. */
        if (!dops || dops->attach_get(z->zid) == z || (z->flags & (ZDIR_F_DELETED | ZDIR_F_QUEUED))) {
            syslog(LOG_ERR, "[Store] zone '%s' (view '%s'): an element of the store without data cannot be replaced (flags %#x, a bug); the version is not registered", name, view,
                   (unsigned)z->flags);
            goto out;
        }
        store_elem_drop_locked(rv, z);
        z = NULL;
    }
    if (z && created && dops && store_zone_entry(entry) && (z->kind & ZDIR_K_STORED)) {
        /* (round 3, rcu-log#2) an element of the store is not taken by the heap directory for a zone of the store: it is not in its index, so it would be queued for it (rv->adds), and the store's
         * detach or drop frees it while queued.  It is here when the store did not take the new version and an attach made the zone resident again in the window of the one retry above (two puts
         * failed): the version is refused (the caller frees the entry) and the zone keeps serving the version of its record. */
        z->flags &= (uint16_t)~ZDIR_F_BUSY;
        syslog(LOG_ERR, "[Store] zone '%s' (view '%s'): the store could not take the new version and the zone is in memory from the store; the version is not registered", name, view);
        rc = DBREG_COMMIT_KEPT;
        goto out;
    }
    dbreg_zone_t *sold = NULL;
    if (z && created && (z->kind & ZDIR_K_STORED)) {
        /* (round 3, review M1) the zone is in memory from the store and the new entry is not one the store keeps (a primary of the database turned secondary or catalog consumer): the
         * element of the store is never taken by the heap directory (it would be queued in rv->adds while it is still in the attach table, and the store's detach or delete would free it
         * there).  The zone is registered as a new element of the heap directory (dbreg_add() puts it first in its chain: the registry finds it from here on); the element of the store leaves
         * the registry once nothing below can fail, and (review Low 1) stays in the attach table, answering with the old data, until the delta published the new element and the queries from before are over (rv->sold,
         * sold_retire_locked()).  The record is not touched here: the reconcile made it the memory of a catalog consumer, and the ingest makes it that of a secondary after this commit (db_store_handover_done()).  (EXTRA-1: a secondary gets a copy of the old data first,
         * dbreg_commit_handover(), so that the new element answers too.) */
        if (z->flags & ZDIR_F_QUEUED) {
            /* (round 3 review, L1) one that the queue holds (a bug) is not set aside: dbreg_pending_drop_view_locked() would retire it as a DELETED one of the store, and the drain of rv->sold
             * after it would retire it once more (a double free, and an element left in the attach table).  Refused, as for an element without data above */
            syslog(LOG_ERR, "[Store] zone '%s' (view '%s'): an element of the store that the queue of the index holds cannot be replaced (flags %#x, a bug); the version is not registered", name, view,
                   (unsigned)z->flags);
            goto out;
        }
        sold = z;
        z = NULL;
    }
    bool fresh = false;
    if (!z) {
        if (!(z = dbreg_add(rv, name, h))) goto out;
        fresh = true;
    }
    z->flags &= (uint16_t)~ZDIR_F_BUSY;                             /* the install that marked it (dbreg_lookup_entry_busy()) is over; the lock is held */
    zone_db_entry_t *cur = zdir_entry(z);
    if (!created && cur != entry) {                                 /* the zone's entry is not the one that was updated (it was taken out of memory meanwhile): the update is lost, say so */
        syslog(LOG_ERR, "[DB] zone %s (view '%s'): the entry that was updated is no longer the zone's; the new version is not served", name, view);
        if (fresh) {
            dbreg_unlink(rv, z);
            free(z);
        }
        rc = -1;
        goto out;
    }
    bool replace = created && cur && cur != entry;                 /* a new entry replaces the one registered earlier */
    bool in_index = created && !fresh && zdir_lookup(dbreg_active_dir_locked(view), z->name) == z;
    bool queue_add = created && !sh && !in_index && !(z->flags & ZDIR_F_QUEUED);
    uint8_t *new_digest = NULL;                                     /* the block of the digest: a zone that has none gets one */
    if (COMMIT_NOMEM() || (replace && !(gent = malloc(sizeof(*gent)))) || (queue_add && !dbreg_queue_reserve(&rv->adds, rv->n_adds, &rv->cap_adds)) ||
        (sold && !sold_reserve(rv)) || (!z->digest && !(new_digest = malloc(32)))) {
        if (fresh) {                                                /* (an element of the store that was to be replaced is still the registry's: nothing changed) */
            dbreg_unlink(rv, z);
            free(z);
        }
        free(new_digest);
        goto out;
    }
    {
        /* (round 3, EXTRA-1) the old entry is closed to UPDATEs before anything changes: the replaced element of the store always (an UPDATE that held its writer lock while the old code only
         * tried it went into an entry that went: lost, with NOERROR), a replaced entry of the heap directory when the new one has a copy of its data (handover).  Not now: nothing changed */
        zone_db_entry_t *oe = sold ? zdir_entry(sold) : (handover && replace && cur == handover) ? cur : NULL;
        /* (sold && handover: the copy must be of the entry that goes; another one came between: copied again) */
        if ((sold && handover && oe != handover) || (oe && !commit_close_old(oe, oe == handover ? expect : 0))) {
            if (fresh) {
                dbreg_unlink(rv, z);
                free(z);
            }
            free(new_digest);
            rc = DBREG_COMMIT_BUSY;
            goto out;
        }
    }
    if (sold) {
        /* (round 3 review, Low 1) out of the registry; DELETED: the store's detach (eviction, image loss) refuses it when it finds it by id in the attach table.  Its entry was closed to UPDATEs
         * above (commit_close_old()), as an eviction closes it, so that an UPDATE of the window is told to try again, not changed in an entry that goes */
        dbreg_unlink(rv, sold);
        sold->flags |= ZDIR_F_DELETED;
        rv->sold[rv->n_sold++] = (dbreg_sold_t){ .z = sold };
        atomic_fetch_add_explicit(&g_dbreg_pending, 1, memory_order_relaxed);
    }
    const bool had_version = !fresh && z->digest != NULL && z->last_result == DBREG_APPLIED;        /* (the directory knew a version of the zone) */
    const uint32_t old_serial = zdir_serial(z);
    uint32_t sec_serial = 0;
    const bool sec_changed = replace && !dbreg_entry_is_db_secondary(entry) && db_secondary_serial(cur, &sec_serial) && sec_serial != serial;      /* (a secondary that becomes a primary with another version) */
    if (new_digest) z->digest = new_digest;
    if (replace) {
        /* The element stays in the index and now points to the new entry (one store: a reader sees the old or the new one); the old
         * entry's reference is given back when the readers that may have it are gone, and the delta looks at it (a catalog consumer
         * that is replaced takes its members with it). */
        gent->entry = cur;
        gone_sec = dbreg_entry_is_db_secondary(cur);
        gent->sh_old = NULL;
        gent->apex_old = NULL;
        gent->served = in_index;
        if (cur->source == ZONE_SRC_DB) atomic_fetch_add_explicit(&g_gone_queries, zone_ctr_get(cur, ZCTR_QUERIES), memory_order_relaxed);       /* (the new entry counts from 0: the hit rate keeps what the old one answered) */
        gent->next = rv->repl;
        rv->repl = gent;
        size_t w = in_index ? 2 : 1;                       /* (counted as the removal of the old entry and the addition of the new one, as in the queues before D1a) */
        rv->n_repl += w;
        gent = NULL;
        atomic_fetch_add_explicit(&g_dbreg_pending, w, memory_order_relaxed);
    }
    /* 0.7 B2: a zone that is in the index (an evicted one that comes back, a replaced one) is served from the new entry as soon as the store below is done: the alias
     * thread is asked to look again after it, not when the version was published into the entry (that was before the entry was reachable).  A zone that is
     * not in the index yet comes with the delta (snapshot_apply_db_delta()), which looks at the ALIAS flag of the element. */
    const bool alias_touch = created && in_index && (entry_has_alias(entry) || entry_has_alias(cur));
    if (created) atomic_store_explicit(&z->entry, entry, memory_order_release);   /* the initial reference of the entry is the registry's */
    if (created && in_index && !cur && zone_entry_ticks(entry) && !rv->tick_full) {     /* (no replacement, no addition: nothing else makes the delta look at the tick list) */
        rv->tick_full = true;
        atomic_fetch_add_explicit(&g_dbreg_pending, 1, memory_order_relaxed);
    }
    if (created && in_index) zone_glue_note_arrival(view, name);       /* 0.7 (B2): the zone is reachable from here: the zones that can use it as a sibling are looked at by the tick */
    if (alias_touch) alias_notify();
    if (queue_add) {
        rv->adds[rv->n_adds++] = z;
        z->flags |= ZDIR_F_QUEUED;
        atomic_fetch_add_explicit(&g_dbreg_pending, 1, memory_order_relaxed);
    }
    z->source_id = source_id;
    zdir_set_serial_locked(z, serial);
    z->flags &= (uint16_t)~ZDIR_F_NOAPEX;                           /* (the data is here: what was learnt about the summary is no question) */
    memcpy(z->digest, digest, 32);
    z->rec_newer = false;
    z->last_result = DBREG_APPLIED;
    z->shadowed = sh;
    z->shadow_by = sh_cfg ? dbreg_config_hidden_by_locked(view) : held_by;
    if (created) {                                                  /* new data in memory: the cache manager starts counting from here */
        z->flags &= (uint16_t)~(ZDIR_F_EVICT_NEXT | ZDIR_F_XFRLOAD | ZDIR_F_BGLOAD);
        z->qseen = 0;
        z->t_load = (uint32_t)dns_mono_ms();
        z->t_age = z->t_load;
    }
    /* a primary that is here because the store did not take its version (t_commit_put_err) stays in memory until it does (dbreg_store_again()): the store has an older version, and nothing would ask for this one
     * again.  An update in place of such a zone keeps the pin.  (Not one that the store has no older version of: a first fill on a disk that fails had every zone in memory, whatever memory-limit said.  Not the root zone, which the store cannot hold: it is read again as ever) */
    const bool put_failed = dops && !no_older && store_zone_entry(entry) && strcmp(name, ".") != 0 && t_commit_put_err != 0 && t_commit_put_err != -ENOTSUP && (t_commit_put_err != -EAGAIN || (z->flags & ZDIR_F_PIN));
    zdir_elem_sync(z, entry);
    if (put_failed) z->flags |= ZDIR_F_PIN;
    pin_charge_set_locked(z, entry);
    /* D1a step 7: data for a zone that was out of memory brings another serial than the directory had (the body of a changed zone that the loader sent because
     * it thought the zone was here, or a fetch that is newer than the summary): the install of an entry is a first load for dns_db_install.c, which sends no
     * NOTIFY then, so the control thread is asked, as for a summary; it finds the zone in memory and sends from it.  A summary that waited for its apex (DUE) too. */
    /* (fresh && rec_older: the version the registry knew nothing of is the one of the record, whose zone was out of memory; the new one stays in memory until it is written, so this is said once) */
    if ((z->flags & ZDIR_F_NOTIFY_DUE) || (created && !cur && had_version && old_serial != serial && !sh) || (created && fresh && put_failed && rec_older && !sh) || (sec_changed && !sh)) (void)nrn_queue_locked(z, rv->name);
    {
        /* the apex of the summary is not used while the data is here (and the engine compares the serial, should this fail).  One with the addresses of NS hosts
         * outside the zone, of the version that is installed, stays: they cannot be made from the image, and the NOTIFY of a zone that is taken out of memory
         * again before it is sent needs them */
        zdir_apex_t *oap = atomic_load_explicit(&z->apex, memory_order_relaxed);
        if (oap && !(oap->naddr_len > 0 && oap->serial == serial)) (void)apex_replace_locked(z, NULL);
    }
    if (z->flags & ZDIR_F_EVICT_NEXT) cache_note_next(z);
    if (created && !fresh && !cur && !(z->flags & (ZDIR_F_PIN | ZDIR_F_NOCACHE)) && dbreg_cache_over_high(0) &&
        atomic_load_explicit(&z->freq, memory_order_relaxed) < atomic_load_explicit(&g_victim_freq, memory_order_relaxed)) {
        /* admission (design 8.3): the zone came into memory for the queries that wait for it, but it is asked for less often than the zones that
         * the cache manager took out last: it answers them, and is the first to go */
        z->flags |= ZDIR_F_EVICT_NEXT;
        cache_note_next(z);
        atomic_fetch_add_explicit(&g_cache_marked, 1, memory_order_relaxed);
    }
    if (held_by) dbreg_holder_yields_locked(rv, held_by);
    if (zdir_entry(z) && !(z->flags & ZDIR_F_QUEUED)) refused_drop_locked(rv, name);      /* (a zone that waits for the index is refused until it is there: snapshot_apply_db_delta()) */
    err_sink = dbreg_err_forget(rv->name, z->name);                 /* (the file ring of the sink is written after the lock, as in dbreg_commit_store()) */
    err_zid = (z->kind & ZDIR_K_STORED) ? z->zid : 0xFFFFFFFFu;
    rc = 0;
out:
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    if (err_sink) dbreg_err_sink_clear(err_zid);
    free(gent);
    if (gone_sec) dbreg_db_secondary_gone();
    if (shadowed) *shadowed = sh_cfg;
    if (created && atomic_load_explicit(&g_cache_limit, memory_order_relaxed)) cache_peak_note();
    return rc;
}

int dbreg_commit_put_err(void) { return t_commit_put_err; }

/* The version of a primary of the database that is in memory and that the store could not take is written again (the ingest thread, between db_store_commit_begin() and _end(), dns_db_ingest.c again_run()).  Once it
 * is stored the zone is one of the store as any other: the pin of a zone of the store goes; a zone that the failed write left in the heap directory leaves it (it answers until the delta, then the store does).  The
 * same for a secondary whose place a primary could not take for lack of memory after the store took the primary's version: nothing is written, the secondary leaves.  The secondary's copy goes with the GC. */
int dbreg_store_again(const char *view, const char *name, uint32_t serial, const uint8_t digest[32], int *err) {
    const dbdir_ops_t *ops = dbdir();
    zone_db_entry_t *e = NULL;
    int64_t source_id = 0;
    uint64_t order = 0;
    uint32_t zid = ZREF_NOZID;
    bool sec = false;
    dbdir_rec_t r;
    *err = 0;
    if (!ops) return DBREG_AGAIN_NONE;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, name, zdir_name_hash(name)) : NULL;
    e = z ? zdir_entry(z) : NULL;
    if (e) {
        sec = dbreg_entry_is_db_secondary(e) && !(z->kind & ZDIR_K_STORED);
        order = atomic_load_explicit(&e->publish_order, memory_order_seq_cst);       /* (before `updated`: an UPDATE after this look changes it) */
        if (!sec && (!store_zone_entry(e) || zdir_serial(z) != serial || !z->digest || memcmp(z->digest, digest, 32) != 0 || atomic_load_explicit(&e->updated, memory_order_relaxed))) e = NULL;
    }
    if (e) {
        source_id = z->source_id;
        atomic_fetch_add_explicit(&e->snapshot_refs, 1, memory_order_relaxed);       /* (held: a delete of the zone may come while the store writes) */
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    if (!e) return DBREG_AGAIN_NONE;                          /* (gone, another version, or changed by an UPDATE: only the memory has that, as ever) */
    if (!sec) *err = ops->put(view, name, e, source_id, serial, digest, ops->settings_id(store_entry_settings(e)), &zid);
    if (*err == 0 && !(ops->rec_get(view, name, &r) && r.state == 2 /* STORE_STATE_STORED */ && !(r.flags & STORE_F_NONSTORE) && r.serial == serial)) *err = sec ? -ENOENT : -ENOSPC;      /* (a full store keeps the record without the image) */
    int rc = DBREG_AGAIN_LATER;
    if (*err != 0) {
        if (sec || *err == -ENOTSUP || *err == -ECANCELED || *err == -EINVAL || *err == -ENODEV) rc = DBREG_AGAIN_NONE;       /* (not a version the store can hold, or not the one it wants) */
        zone_entry_unref(e);
        return rc;
    }
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    rec_told_drop_locked(r.zid);                              /* (the record has the version) */
    rv = dbreg_view_get(view, false);
    z = rv ? dbreg_find(rv, name, zdir_name_hash(name)) : NULL;
    if (!z || zdir_entry(z) != e) {
        rc = DBREG_AGAIN_DONE;                                /* (it left meanwhile) */
    } else if (z->kind & ZDIR_K_STORED) {
        const zone_ext_shared_t *sh = store_entry_settings(e);
        if (!sh || sh->ext.cache_mode != 1) z->flags &= (uint16_t)~ZDIR_F_PIN;        /* (the pin of the failed write; the one of the settings stays) */
        pin_charge_set_locked(z, e);
        rc = DBREG_AGAIN_DONE;
    } else if (!dbreg_queue_reserve(&rv->removes, rv->n_removes, &rv->cap_removes)) {
        *err = -ENOMEM;
    } else if (!sec && !commit_close_old(e, order)) {
        *err = -EBUSY;                                        /* (an UPDATE is at it: it would be lost with the entry) */
    } else {
        sold_drop_name_locked(rv, name);
        heap_elem_leave_locked(rv, view, z);
        rc = DBREG_AGAIN_DONE;
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    if (rc == DBREG_AGAIN_DONE && sec) dbreg_db_secondary_gone();      /* (a version that was written asked for it when the zone has a copy, xfr_store_db_primary_stored()) */
    zone_entry_unref(e);
    return rc;
}

zone_seen_t zone_seen(const char *view, const char *name) {
    zone_seen_t s = { .there = -1 };
    if (!atomic_load_explicit(&g_published, memory_order_acquire)) return s;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    const dbreg_view_t *const rv = dbreg_view_get(view, false);
    const dbreg_zone_t *const z = rv ? dbreg_find(rv, name, zdir_name_hash(name)) : NULL;
    if (z) s.there = dbreg_feed_look(z, &s.key);
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    const dbdir_ops_t *const ops = dbdir();
    dbdir_rec_t r;
    s.asked = true;
    if (s.there >= 0 || !ops || !ops->rec_get(view, name, &r)) return s;
    const bool other = (r.flags & STORE_F_NONSTORE) != 0, change = (r.flags & STORE_F_KIND_CHG) != 0;      /* (as db_store_feed_one() has it) */
    s.there = other != change ? -1 : !other && r.state == STORE_STATE_STORED;
    s.key = s.there == 1 ? dbreg_feed_key(r.digest) : r.flags & STORE_F_REJECTED_NEW ? DBREG_FEED_NEVER : 0;
    return s;
}

void zone_published_new(const char *view, const char *name, const zone_seen_t *before) {
    const zone_seen_t now = zone_seen(view, name);
    if (now.asked && !(before->asked && now.there == before->there && now.key == before->key)) zone_published_say(view, name);
}

int dbreg_commit(const char *view, const char *name, zone_db_entry_t *entry, bool created, int64_t source_id,
                 uint32_t serial, const uint8_t digest[32], bool *shadowed) {
    const zone_seen_t was = zone_seen(view, name);
    const int rc = dbreg_commit_x(view, name, entry, created, source_id, serial, digest, shadowed, NULL, 0);
    zone_published_new(view, name, &was);
    return rc;
}

int dbreg_commit_handover(const char *view, const char *name, zone_db_entry_t *entry, int64_t source_id, uint32_t serial, const uint8_t digest[32], bool *shadowed,
                          const zone_db_entry_t *old, uint64_t copied) {
    const int rc = dbreg_commit_x(view, name, entry, true, source_id, serial, digest, shadowed, old, copied);
    zone_published_say(view, name);
    return rc;
}

/* 0.7 M3: the body of a zone that nobody waits for (the background fetch of the wanted bodies) goes to the store as it is, as an image: no entry, no element of the registry, no change for the
 * index (the zone is attached from its record when the next query asks for it).  0.8: so for a zone that changed too (with a small memory-limit and steady queries the changed versions waited for room in memory
 * that never came: they were not served and nobody was notified).  Not for a zone that is in memory, or that a query waits for (it has an element), that is hidden by a zone of karidns.conf or a catalog
 * member, or is pinned (cache-mode 1: it is read into memory): these take the way of an entry.  DBREG_STORE_ONLY: the image is in the store (the record has the zone id *zid);
 * DBREG_STORE_ENTRY: not changed, the caller makes an entry and commits it as before (also when the store cannot take the zone, and when an entry appeared while the image was written: the
 * commit then finds this version in the store already); -1: out of memory. */
static zdir_apex_t *apex_from_image(const zone_image_t *img);
static bool notify_off(const char *view, const char *zone, const zone_ext_shared_t *sh);
static bool notify_table_locked(const char *view, const char *name, zdir_apex_t *ap, zone_ext_shared_t *shared);
static void notify_table_renew(const char *view, const char *name, const zone_image_t *img, zone_ext_shared_t *shared, bool off);
typedef struct {
    bool notify;                               /* the version the secondaries were told of, or could have, is another one */
} store_only_t;
static bool store_only_look(const char *view, const char *name, uint32_t serial, zone_ext_shared_t *shared, store_only_t *so) {
    const dbdir_ops_t *ops = dbdir();
    if (!ops || !ops->put_image) return false;
    if (shared && shared->ext.cache_mode == 1) return false;
    if (dbreg_config_shadows(view, name)) return false;
    dbdir_rec_t prev;
    const bool has_prev = ops->rec_get(view, name, &prev);
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    /* the version of before, as dbreg_commit_store() sees it: that of the record (one that the reconcile made for a zone no version came for yet has the serial 0), or the one that was served while the disk took not even the
     * record of it (g_rec_told) */
    uint32_t told = 0;
    bool told_known = false;
    const bool was_told = has_prev && rec_told_get_locked(prev.zid, zdir_name_hash(name), prev.serial, &told, &told_known);
    const bool had_rec = has_prev && (prev.state == 2 /* STORE_STATE_STORED */ || prev.serial != 0);
    so->notify = (had_rec || was_told) && ((told_known ? told : prev.serial) != serial || (was_told && !told_known));
    dbreg_view_t *rv = dbreg_view_get(view, false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, name, zdir_name_hash(name)) : NULL;
    const bool resident = z && (zdir_entry(z) != NULL || z->digest != NULL);
    const bool member = !resident && dbreg_holder_locked(view, name);
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return !resident && !member;
}
bool dbreg_store_only_candidate(const char *view, const char *name, uint32_t serial, zone_ext_shared_t *shared) {
    store_only_t so;
    return store_only_look(view, name, serial, shared, &so);
}

int dbreg_commit_store_only(const char *view, const char *name, const zone_image_t *img, int64_t source_id, uint32_t serial, const uint8_t digest[32], zone_ext_shared_t *shared) {
    const dbdir_ops_t *ops = dbdir();
    store_only_t so;
    commit_window(0, view, name);
    if (!store_only_look(view, name, serial, shared, &so)) return DBREG_STORE_ENTRY;
    const bool off = notify_off(view, name, shared), tell = so.notify && !off;
    zdir_apex_t *ap = tell ? apex_from_image(img) : NULL;
    uint32_t zid = ZREF_NOZID;
    commit_window(2, view, name);
    if (ops->put_image(view, name, img, source_id, serial, digest, ops->settings_id(shared), &zid) != 0) {
        free(ap);
        return DBREG_STORE_ENTRY;
    }
    commit_window(1, view, name);
    bool old = false, member, lost = false;
    {
        pthread_mutex_lock(&g_zone_db_rebuild_lock);
        dbreg_view_t *rv = dbreg_view_get(view, false);
        dbreg_zone_t *z = rv ? dbreg_find(rv, name, zdir_name_hash(name)) : NULL;
        const bool resident = z && zdir_entry(z) != NULL;
        /* (attached or fetched from the older record while the image was written.  The serial does not tell: the data or the settings of a zone can change without it; the digest has both, image_digest() of dns_pdns_reader.c) */
        old = resident && (zdir_serial(z) != serial || !z->digest || memcmp(z->digest, digest, 32) != 0);
        if (old) z->rec_newer = true;                          /* (nothing has changed for the feeds yet) */
        member = !resident && dbreg_holder_locked(view, name);
        if (zid != ZREF_NOZID) rec_told_drop_locked(zid);
        /* the NOTIFY is due whatever a query did meanwhile: the record has the new version from here on, and the commit of an entry would find no change any more */
        if (tell && !member) atomic_fetch_add_explicit(&g_nrn_queued, 1, memory_order_relaxed);      /* (dbstatus: the NOTIFYs of zones out of memory) */
        if (tell && member) {
            free(ap);
        } else if (tell && !notify_table_locked(view, name, ap, shared)) {
            pthread_mutex_lock(&g_nlater_lock);
            lost = !owed_set(zid);
            pthread_mutex_unlock(&g_nlater_lock);
        }
        if (!tell) notify_table_renew(view, name, img, shared, off);
        pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    }
    if (lost) syslog(LOG_WARNING, "[Notify] zone '%s' (view '%s'): no NOTIFY is sent: there is no memory to remember it (the secondaries find the change at their next refresh)", name, view);
    commit_window(3, view, name);
    if (old || member) return DBREG_STORE_ENTRY;                /* (the entry in memory is updated in place; or a member or a replica came that has to go) */
    zone_published_say(view, name);
    if (so.notify) zone_glue_note_arrival(view, name);          /* (its addresses may be the glue of other zones) */
    if (dbreg_err_forget(view, name)) dbreg_err_sink_clear(zid);
    return DBREG_STORE_ONLY;
}

/* A zone of a batch that is not kept in memory because the limit is reached (design 3.3, 8.3): the directory element with the serial, the digest and
 * the settings the loader sent and no data.  The element is queued for the index if it is not in it; the next query for the zone fetches the data.
 * A zone that has data in memory is left as it is (an element that is resident keeps serving: the caller decided on a stale view) and the result is
 * DBREG_COLD_RESIDENT: the version that was offered is not what the Backend has, so the caller has the loader send it again.  0: recorded; -1: out of memory. */
int dbreg_commit_cold(const char *view, const char *name, int64_t source_id, uint32_t serial, const uint8_t digest[32], zone_ext_shared_t *shared) {
    const cfg_look_t look = dbreg_config_look(view, name);
    const zone_seen_t was = zone_seen(view, name);
    int rc = -1;
    bool err_sink = false;
    uint32_t err_zid = ZREF_NOZID;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    const bool sh_cfg = dbreg_config_hides_locked(&look, view, name);
    const uint8_t held_by = sh_cfg ? DBREG_SH_NONE : dbreg_holder_locked(view, name);
    bool sh = sh_cfg || held_by;
    dbreg_view_t *rv = dbreg_view_get(view, true);
    if (!rv) goto out;
    uint32_t h = zdir_name_hash(name);
    dbreg_zone_t *z = dbreg_find(rv, name, h);
    bool fresh = false;
    if (!z) {
        if (!(z = dbreg_add(rv, name, h))) goto out;
        fresh = true;
    }
    if (zdir_entry(z) || dbdir()) {
        /* the data is here (a fetch brought it while the body was on its way): nothing is recorded, the caller has the loader send the body again.  (round 3, rcu-log#1) So for any zone
         * while the store is the directory: an element of the queue for the heap index (rv->adds) must never be one of the store, whose drops (dbreg_fetch_end(), dbreg_delete_store(),
         * dbreg_reject_ex(), the commits) free it at once, nor one that a store commit could adopt (ZDIR_K_STORED) while queued.  (An element of the store exists only with the store, and
         * g_dbdir is never taken back once set: dbdir() covers it.) */
        if (fresh) {
            dbreg_unlink(rv, z);
            free(z);
        }
        rc = DBREG_COLD_RESIDENT;
        goto out;
    }
    bool in_index = !fresh && zdir_lookup(dbreg_active_dir_locked(view), z->name) == z;
    bool queue_add = !sh && !in_index && !(z->flags & ZDIR_F_QUEUED);
    zdir_gent_t *gent = NULL;
    bool seen;
    zone_ext_shared_t *osh = zdir_settings(z, &seen);
    uint8_t *new_digest = NULL;
    /* the old settings are given back through the garbage (a reader may hold them); a zone that had none leaves nothing to give back, and no entry is made: an entry
     * that frees nothing would count against the bound of the garbage (a start of a million zones would publish a thousand times) */
    if ((osh && osh != shared && !(gent = malloc(sizeof(*gent)))) || (queue_add && !dbreg_queue_reserve(&rv->adds, rv->n_adds, &rv->cap_adds)) ||
        (!z->digest && !(new_digest = malloc(32)))) {
        free(gent);
        if (fresh) {
            dbreg_unlink(rv, z);
            free(z);
        }
        goto out;
    }
    const bool had_version = !fresh && z->digest != NULL && z->last_result == DBREG_APPLIED;        /* (a version the directory knew: a new serial is a change, not a first sight) */
    if (new_digest) z->digest = new_digest;
    if (osh != shared || !seen) {              /* the settings of the zone (its allow-query and `cache` setting are read from them while it is out of memory) */
        if (shared) zone_ext_shared_ref(shared);
        atomic_store_explicit(&z->sh, zdir_settings_word(shared), memory_order_release);
        if (gent) {
            gent->entry = NULL;
            gent->sh_old = osh;
            gent->apex_old = NULL;
            gent->served = false;
            garb_ent_push_locked(gent);           /* a reader may hold the old settings: given back with the garbage of the next retired snapshot */
        }
    }
    if (queue_add) {
        rv->adds[rv->n_adds++] = z;
        z->flags |= ZDIR_F_QUEUED;
        atomic_fetch_add_explicit(&g_dbreg_pending, 1, memory_order_relaxed);
    }
    uint8_t cm = shared ? shared->ext.cache_mode : 0;
    z->flags = (uint16_t)((z->flags & ~(ZDIR_F_PIN | ZDIR_F_NOCACHE)) | (cm == 1 ? ZDIR_F_PIN : cm == 2 ? ZDIR_F_NOCACHE : 0));
    z->source_id = source_id;
    if (had_version && zdir_serial(z) != serial && !sh) z->flags |= ZDIR_F_NOTIFY_DUE;       /* the NOTIFY goes out when the apex of this version is here (dbreg_set_apex()) */
    zdir_set_serial_locked(z, serial);
    memcpy(z->digest, digest, 32);
    z->last_result = DBREG_APPLIED;
    z->shadowed = sh;
    z->shadow_by = sh_cfg ? dbreg_config_hidden_by_locked(view) : held_by;
    /* a fetch of the zone is on its way (LOADING): the serial, the settings and the digest above are the newer truth, but the state is the fetch's -
     * putting ABSENT here made the next query ask the loader a second time, and a loader that sends summaries could double every fetch */
    if (atomic_load_explicit(&z->state, memory_order_relaxed) != ZDIR_ST_LOADING) {
        atomic_store_explicit(&z->state, ZDIR_ST_ABSENT, memory_order_release);
        atomic_fetch_add_explicit(&g_cache_cold, 1, memory_order_relaxed);
    }
    if (held_by) dbreg_holder_yields_locked(rv, held_by);
    if (!(z->flags & ZDIR_F_QUEUED)) refused_drop_locked(rv, name);
    err_sink = dbreg_err_forget(rv->name, z->name);
    err_zid = (z->kind & ZDIR_K_STORED) ? z->zid : ZREF_NOZID;
    rc = 0;
out:
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    if (err_sink) dbreg_err_sink_clear(err_zid);
    if (rc == 0) zone_published_new(view, name, &was);
    return rc;
}

/* D17-1 (the lock is held): the DB zone of this name is hidden by a catalog member (DBREG_SH_CATALOG), until the next delta shows it, or by a replica (DBREG_SH_REPLICA) */
static dbreg_zone_t *dbreg_hidden_zone_locked(const char *view, const char *name, uint8_t by) {
    dbreg_view_t *rv = dbreg_view_get(view, false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, name, zdir_name_hash(name)) : NULL;
    return z && dbreg_zone_known(z) && z->shadowed && z->shadow_by == by ? z : NULL;
}

/* ... (the lock is held, in the rebuild): the DB zone of this name that a catalog member hid, or that "database none;" hid while a member had the name, is served from this rebuild on: the member goes */
static bool dbreg_takes_name_back_locked(const view_config_t *vc, const char *name) {
    if (vc->database_none) return false;
    dbreg_view_t *rv = dbreg_view_get(vc->name ? vc->name : "", false);
    const dbreg_zone_t *z = rv ? dbreg_find(rv, name, zdir_name_hash(name)) : NULL;
    return z && dbreg_zone_known(z) && z->shadowed && (z->shadow_by == DBREG_SH_CATALOG || z->shadow_by == DBREG_SH_VIEW);
}

zone_db_entry_t *dbreg_lookup_entry(const char *view, const char *name) {
    zone_db_entry_t *e = NULL;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    if (rv) {
        dbreg_zone_t *z = dbreg_find(rv, name, zdir_name_hash(name));
        if (z) e = zdir_entry(z);
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return e;
}

bool dbreg_db_secondary_of(const char *view, const char *name, bool *catalog, int64_t *source_id) {
    bool ok = false;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, name, zdir_name_hash(name)) : NULL;
    zone_db_entry_t *e = z ? zdir_entry(z) : NULL;
    if (dbreg_entry_is_db_secondary(e)) {                     /* (the registry holds the entry's reference: it is not freed while the lock is held) */
        rcu_aux_read_lock();                                  /* (a swap of the settings block retires the old one after a grace period) */
        const zone_config_t *dc = atomic_load_explicit(&e->dbcfg, memory_order_acquire);
        if (catalog) *catalog = dc && dc->is_catalog;
        rcu_aux_read_unlock();
        if (source_id) *source_id = z->source_id;
        ok = true;
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return ok;
}

/* The ingest thread takes the entry of a zone to install a new version into it (a long time: the zone is built and published meanwhile).  The
 * zone is marked busy under the lock, so the cache manager cannot take it out of memory in between (the new version would be published into an
 * entry that is going to the garbage, the element would claim data it does not have, and the byte totals would be reduced twice).  The mark is
 * removed by dbreg_commit() or dbreg_reject() of the same zone, which every way out of the install calls.  The entry is held (xfr_entry_release()): a delete
 * of the zone by another thread does not wait for the install. */
zone_db_entry_t *dbreg_lookup_entry_busy(const char *view, const char *name) {
    zone_db_entry_t *e = NULL;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    if (rv) {
        dbreg_zone_t *z = dbreg_find(rv, name, zdir_name_hash(name));
        if (z && (e = zdir_entry(z)) != NULL) {
            z->flags |= ZDIR_F_BUSY;
            xfr_entry_hold(e);
        }
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return e;
}

/* The install of a body that was marked the zone busy (dbreg_lookup_entry_busy()) ended without a commit or a rejection (the record is gone or cannot be read, the stamp moved): the mark goes, or the zone could
 * never be taken out of memory again (dbreg_evict_locked() and store_detach_locked() skip a busy zone). */
void dbreg_busy_clear(const char *view, const char *name) {
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, name, zdir_name_hash(name)) : NULL;
    if (z) z->flags &= (uint16_t)~ZDIR_F_BUSY;
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
}

bool dbreg_reject(const char *view, const char *name, int64_t source_id, const char *reason) { return dbreg_reject_ex(view, name, source_id, reason, true); }

/* The limits of karidns.conf are looked at by the gate of every install (max-records & co.), by the check of an image and by the loader's reader (max-zone-records, max-zone-bytes), which names the option in the text
 * of its ZONE_FAILED: the text is all that the stream has of the reason. */
uint16_t dbreg_reject_flags(const char *reason) {
    static const char *const limits[] = { "over a limit of the configuration", "max-zone-records", "max-zone-bytes" };
    for (size_t i = 0; reason && i < sizeof(limits) / sizeof(limits[0]); i++)
        if (strstr(reason, limits[i])) return STORE_F_REJECTED_NEW | STORE_F_REJ_LIMIT;
    return STORE_F_REJECTED_NEW;
}

bool dbreg_reject_ex(const char *view, const char *name, int64_t source_id, const char *reason, bool mark_record) { return dbreg_reject_zone(view, name, source_id, reason, mark_record, mark_record ? DBREG_REJ_DATA : DBREG_REJ_NONE); }
bool dbreg_reject_zone(const char *view, const char *name, int64_t source_id, const char *reason, bool mark_record, int verdict) {
    const zone_seen_t was = zone_seen(view, name);
    bool ok = false;
    uint32_t zid = 0xFFFFFFFFu;
    const dbdir_ops_t *ops = dbdir();
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    /* With the store a rejected zone gets no element of its own (its text goes to the ring): the element that the install found or made for it goes unless it holds data in memory.  Without the store the
     * element is what keeps the zone known as rejected (the heap directory). */
    dbreg_view_t *rv = dbreg_view_get(view, ops == NULL);
    if (ops) ok = true;
    if (rv) {
        uint32_t h = zdir_name_hash(name);
        dbreg_zone_t *z = dbreg_find(rv, name, h);
        /* (a zone that was a primary, out of memory, and is no zone now: its element leaves the index, where a query would find it and wait, and another one keeps the reason) */
        if (z && !ops && verdict == DBREG_REJ_KIND && !zdir_entry(z) && ((z->flags & ZDIR_F_QUEUED) || zdir_lookup(dbreg_active_dir_locked(view), z->name) == z) &&
            dbreg_queue_reserve(&rv->removes, rv->n_removes, &rv->cap_removes)) {
            dbreg_unlink(rv, z);
            z->flags |= ZDIR_F_DELETED;
            rv->removes[rv->n_removes++] = z;
            atomic_fetch_add_explicit(&g_dbreg_pending, 1, memory_order_relaxed);
            z = NULL;
        }
        if (!z && !ops) z = dbreg_add(rv, name, h);
        if (z) {
            z->flags &= (uint16_t)~ZDIR_F_BUSY;                 /* the install that marked it is over */
            if (z->kind & ZDIR_K_STORED) zid = z->zid;
            if (!zdir_entry(z)) {
                z->source_id = source_id;
                if (ops && (z->kind & ZDIR_K_STORED) && ops->attach_get(z->zid) != z && !(z->flags & ZDIR_F_DELETED)) {
                    store_elem_drop_locked(rv, z);               /* (nothing is in memory and nothing else holds the element: it only said "loading") */
                    z = NULL;
                } else if (!ops && (verdict == DBREG_REJ_DATA || (verdict == DBREG_REJ_NONE && refused_has(rv, name)))) {      /* (no verdict on this version: the one before is refused still, and the zone is there) */
                    atomic_store_explicit(&z->state, ZDIR_ST_REFUSED, memory_order_release);
                    refused_note_locked(rv, z);
                } else {
                    if (verdict == DBREG_REJ_KIND) refused_drop_locked(rv, name);
                    atomic_store_explicit(&z->state, ZDIR_ST_ERROR, memory_order_release);
                }
            }
            if (z) z->last_result = DBREG_REJECTED;
            ok = true;
        }
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    uint64_t stamp = 0;
    if (ok && ops) {                                       /* 0.7 S3: the store's record of the zone (an older version that keeps serving) is not offered to a loader as up to date */
        dbdir_rec_t r;
        if (ops->rec_get(view, name, &r)) {
            zid = r.zid;
            stamp = dbreg_err_stamp(&r);
            if (mark_record) ops->note_flags(r.zid, dbreg_reject_flags(reason), STORE_F_REJ_LIMIT & ~dbreg_reject_flags(reason));       /* (what is cleared wins) */
        }
    }
    /* a body that was refused for a stamp the record no longer has (mark_record false) is not a rejection of the version that the record has now: no text is kept for it, in either ring */
    if (ok && mark_record) dbreg_err_note_st(view, name, zid, stamp, reason && reason[0] ? reason : "rejected");
    zone_published_new(view, name, &was);
    return ok;
}

/* ---- D1a milestone 2: a fetch of a zone that is in the directory and not in memory (the ingest thread asks the loader for it) ---- */
/* The store's record of a zone for a caller that holds the registry lock (0.7 L9).  The reader of the store waits for a cell that is being written, up to half a second, and sleeps while it does: not with the
 * lock that every ingest thread, every park and every control command asks for.  So the lookup here never sleeps (store_reader_nosleep()), and a cell that is busy comes back as -1: the caller lets the lock
 * go, waits a moment (rec_busy_pause()) and looks again from the start.  1: the record is in *r; 0: there is none. */
#define REC_BUSY_TRIES 40
static int rec_get_locked(const dbdir_ops_t *ops, const char *view, const char *zone, dbdir_rec_t *r) { return ops->rec_get_nb(view, zone, r); }
static void rec_busy_pause(void) {
    struct timespec ts = { 0, 100000 };
    nanosleep(&ts, NULL);
}

/* D17-1: does the database have a zone of this name in this view?  DBREG_OWN_READY: with a version to answer with (in memory, or stored, or read at the next query: cold), or a secondary, which makes its
 * first transfer only when it is shown; DBREG_OWN_KNOWN: without one (its body is not read yet, or was refused).  locked: the caller holds the registry lock, and nothing here sleeps (a cell of
 * the store that is being written: KNOWN, and the catalogs are looked at again).  A view that says "database none;" has no zone of the database, whatever the registry and the store still have. */
int dbreg_own_zone(const char *view, const char *name, bool locked) {
    if (view_database_none(view)) return DBREG_OWN_NONE;
    if (!locked) pthread_mutex_lock(&g_zone_db_rebuild_lock);
    const dbreg_view_t *rv = dbreg_view_get(view, false);
    const dbreg_zone_t *z = rv ? dbreg_find(rv, name, zdir_name_hash(name)) : NULL;
    int own = !z ? DBREG_OWN_NONE : zdir_entry(z) || (!(z->kind & ZDIR_K_STORED) && dbreg_zone_known(z)) ? DBREG_OWN_READY : DBREG_OWN_KNOWN;
    if (!locked) pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    const dbdir_ops_t *ops = dbdir();
    if (own == DBREG_OWN_READY || !ops) return own;
    dbdir_rec_t r;                                                  /* (a zone of the store that is not in memory has no element) */
    const int gr = locked ? rec_get_locked(ops, view, name, &r) : ops->rec_get(view, name, &r) ? 1 : 0;
    if (gr < 0) {
        atomic_store_explicit(&g_catalog_recheck, true, memory_order_release);
        atomic_store_explicit(&g_replica_recheck, true, memory_order_release);
    }
    if (gr > 0 && r.state == 2 /* STORE_STATE_STORED */ && !(r.flags & STORE_F_NONSTORE)) return DBREG_OWN_READY;
    return gr != 0 ? DBREG_OWN_KNOWN : own;
}

/* 0.7 store S2 (L3), one section of the registry lock for the whole attach: the zone's element is made (LOADING, from the store's record that the caller read before the lock) and the
 * new entry is committed to it, as dbreg_commit() commits an install, under the one lock, so that nothing can come between (a summary of the ingest thread, a delete, a fetch: they
 * see the zone with no element, or resident).  Before this the attach took the lock for the begin, for the check of a heap zone of the same name, for the commit and for the touch, and the
 * begin read the record under it (a fault on the table's page held every attach and the ingest thread up).  The record is looked at once more inside the lock, by name, a few hundred
 * nanoseconds because the cells were read a moment ago: a delete, or a newer version, that came after the caller read it is seen here (a delete that comes later finds the element and
 * takes it away).
 * DBREG_ATT_STARTED: the entry is the zone's now (the caller must not free it); RESIDENT: the zone is in memory already; BUSY: a fetch or another attach is on its way (it wakes the
 * queries); STALE: the record is not the one the caller read (read it again); NOT: not a zone to attach (an element of another kind, out of memory): the caller keeps its entry, and the
 * zone is read from the database.  bg: nobody waits for the zone (a CNAME or glue target): it is marked to go first when memory-limit needs room (dbreg_bg_loaded()). */
static void att_unlock(const dbreg_attach_info_t *o) {
    if (o && o->under_lock) o->under_lock(o->under_arg);          /* (0.7 fix 7: the staged element of the worker's attach leaves its table under the lock: see adopt_job()) */
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
}

/* the registry's side of an attach of a stored zone, with the lock held (dbreg_attach_store(), dbreg_attach_store_n()); the lock is not released here, and what the commit leaves for after the unlock is in *post.
 * *busy: a cell of the store is being written, so the record cannot be looked at now (the result is STALE; dbreg_attach_store() retries after a pause). */
static int attach_store_locked(const dbdir_ops_t *ops, const char *view, const char *name, const dbdir_rec_t *rec, zone_db_entry_t *entry, dbreg_attach_info_t *offered, const cfg_look_t *look, commit_post_t *post, bool *busy) {
    *busy = false;
    dbreg_view_t *rv = dbreg_view_get(view, true);
    dbreg_zone_t *z = rv ? dbreg_find(rv, name, zdir_name_hash(name)) : NULL;
    if (!rv) return DBREG_ATT_NOT;
    if (z) return zdir_entry(z) ? DBREG_ATT_RESIDENT : atomic_load_explicit(&z->state, memory_order_relaxed) == ZDIR_ST_LOADING ? DBREG_ATT_BUSY : DBREG_ATT_NOT;       /* (an element of the name that is not resident and not LOADING is not the store's to attach over) */
    /* 0.7 M4: the record was read by the store with its sequence word; when the word is the same, nothing has been written to the record since (no search in the name index, no cell read: a page that is not in memory
     * is a wait for the disk, or on ZFS a copy out of the cache, with every other attach waiting for this lock).  The word is more than the version: a stamp that the manifest of a pass writes again, a flag,
     * moves it too, and that is no reason to throw the entry away; so when it is not the same the record is read again, by name, and compared as it always was (and a cell that is being written is waited for
     * outside the lock, a few times). */
    if (!(rec->seq_set && ops->rec_unchanged && ops->rec_unchanged(rec))) {
        dbdir_rec_t cur;
        const int gr = rec_get_locked(ops, view, name, &cur);
        if (gr < 0) {                                                   /* (a cell of the store is being written: not now) */
            *busy = true;
            return DBREG_ATT_STALE;
        }
        if (gr == 0 || cur.state != 2 /* STORE_STATE_STORED */ || (cur.flags & STORE_F_NONSTORE) || cur.zid != rec->zid || cur.serial != rec->serial || cur.source_id != rec->source_id || memcmp(cur.digest, rec->digest, 32) != 0) return DBREG_ATT_STALE;
        offered->flags = cur.flags;
    }
    z = store_elem_make_locked(rv, view, name, rec);
    if (!z) return DBREG_ATT_NOT;
    bool shadowed = false;
    /* the commit keeps the lock (and drops the element it was given when it does not take the entry) */
    if (dbreg_commit_store(view, name, entry, true, offered->source_id, offered->serial, offered->digest_set ? offered->digest : rec->digest, &shadowed, offered, true, look, post) != 0) return DBREG_ATT_NOT;
    return DBREG_ATT_STARTED;
}

static void attach_offered_init(dbreg_attach_info_t *offered, const dbdir_rec_t *rec, bool bg, void (*under_lock)(void *), void *under_arg) {
    memset(offered, 0, sizeof(*offered));
    offered->source_id = rec->source_id;
    offered->serial = rec->serial;
    offered->flags = rec->flags;
    offered->bg = bg;
    offered->under_lock = under_lock;
    offered->under_arg = under_arg;
    memcpy(offered->digest, rec->digest, 32);
    for (int i = 0; i < 32; i++) offered->digest_set |= offered->digest[i] != 0;
}

static void reg_lock_for_attach(void);         /* (0.7 attach-align: the registry lock, taken by an attach: the manager lets it in between its slices) */
int dbreg_attach_store(const char *view, const char *name, const dbdir_rec_t *rec, zone_db_entry_t *entry, bool bg, void (*under_lock)(void *), void *under_arg) {
    const dbdir_ops_t *ops = dbdir();
    if (!ops || !store_zone_entry(entry)) {
        if (under_lock) {
            pthread_mutex_lock(&g_zone_db_rebuild_lock);
            att_unlock(&(dbreg_attach_info_t){ .under_lock = under_lock, .under_arg = under_arg });
        }
        return DBREG_ATT_NOT;
    }
    dbreg_attach_info_t offered;
    attach_offered_init(&offered, rec, bg, under_lock, under_arg);
    const cfg_look_t look = dbreg_config_look(view, name);              /* (the configuration's snapshot is not taken under the registry lock) */
    for (int attempt = 0;; attempt++) {
        reg_lock_for_attach();
        commit_post_t post;
        memset(&post, 0, sizeof(post));
        bool busy;
        const int r = attach_store_locked(ops, view, name, rec, entry, &offered, &look, &post, &busy);
        if (busy && attempt < REC_BUSY_TRIES) {
            att_unlock(NULL);
            rec_busy_pause();
            continue;
        }
        att_unlock(&offered);                                           /* (the hook of the worker's staged element, then the lock) */
        commit_post_run(&post);
        return r;
    }
}

/* 0.7 M4: the attach of up to DBREG_ATT_BATCH zones in one section of the registry's lock (the hot list: a thread that has made the entries of 32 zones registers them together, so that the lock is
 * taken and left once for them, and the zones of the batch are not interleaved with the single attaches of the queries one lock round trip each).  Each item is judged as dbreg_attach_store() judges
 * it (item->result); an item whose record cell is being written is STALE (the caller reads it again as it does for a single attach); nothing waits inside the lock. */
void dbreg_attach_store_n(dbreg_att_item_t *it, size_t n) {
    const dbdir_ops_t *ops = dbdir();
    for (size_t i = DBREG_ATT_BATCH; i < n; i++) it[i].result = DBREG_ATT_NOT;       /* (a section of the lock takes no more than a batch: the caller keeps the entries of the rest) */
    if (n > DBREG_ATT_BATCH) n = DBREG_ATT_BATCH;
    dbreg_attach_info_t offered[DBREG_ATT_BATCH];
    commit_post_t post[DBREG_ATT_BATCH];
    cfg_look_t look[DBREG_ATT_BATCH];
    bool live[DBREG_ATT_BATCH];
    bool done[DBREG_ATT_BATCH] = { false };
    bool any = false;
    for (size_t i = 0; i < n; i++) {
        it[i].result = DBREG_ATT_NOT;
        live[i] = ops && store_zone_entry(it[i].entry);
        if (!live[i]) continue;
        attach_offered_init(&offered[i], it[i].rec, it[i].bg, NULL, NULL);
        look[i] = dbreg_config_look(it[i].view, it[i].name);
        memset(&post[i], 0, sizeof(post[i]));
        any = true;
    }
    if (!any) return;
    /* an item whose record has a cell that is being written is looked at again after a pause, outside the lock, as the single attach does (a few times; then it is STALE) */
    for (int attempt = 0;; attempt++) {
        bool again = false;
        reg_lock_for_attach();
        for (size_t i = 0; i < n; i++) {
            if (!live[i]) continue;
            bool busy;
            it[i].result = attach_store_locked(ops, it[i].view, it[i].name, it[i].rec, it[i].entry, &offered[i], &look[i], &post[i], &busy);
            if (busy && attempt < REC_BUSY_TRIES) {
                again = true;                                           /* (this item stays: the others are done) */
            } else {
                live[i] = false;
                done[i] = true;
            }
        }
        pthread_mutex_unlock(&g_zone_db_rebuild_lock);
        for (size_t i = 0; i < n; i++) {
            if (done[i]) {
                commit_post_run(&post[i]);
                done[i] = false;
            }
        }
        if (!again) return;
        rec_busy_pause();
    }
}

bool dbreg_err_get_locked(const char *view, const char *zone, uint32_t zid, char *out, size_t cap) {
    uint64_t stamp = 0;
    const dbdir_ops_t *ops = dbdir();
    if (ops && zid != 0xFFFFFFFFu) {
        dbdir_rec_t r;
        if (rec_get_locked(ops, view, zone, &r) == 1 && r.zid == zid) stamp = dbreg_err_stamp(&r);
        else zid = 0xFFFFFFFFu;                                              /* (no record, or a cell that is being written: only the ring in memory) */
    }
    return dbreg_err_get_st(view, zone, zid, stamp, out, cap);
}

/* was the version that the database has now refused?  Of a zone of the store its record says it, also after a restart */
bool dbreg_rejected_locked(const char *view, const dbreg_zone_t *z) {
    const dbdir_ops_t *const ops = dbdir();
    dbdir_rec_t r;
    if (ops && (z->kind & ZDIR_K_STORED) && rec_get_locked(ops, view, z->name, &r) == 1) return (r.flags & STORE_F_REJECTED_NEW) != 0;
    return z->last_result == DBREG_REJECTED;
}

/* the text of a refusal that marks the store's record and nothing else (a body that the loader cannot read), kept for the version the record has */
void dbreg_err_note_record(const char *view, const char *zone, const char *text) {
    const dbdir_ops_t *ops = dbdir();
    dbdir_rec_t r;
    if (ops && ops->rec_get(view, zone, &r)) dbreg_err_note_st(view, zone, r.zid, dbreg_err_stamp(&r), text && text[0] ? text : "rejected");
}

int dbreg_fetch_begin(const char *view, const char *zone) {
    int rc = DBREG_FETCH_NONE;
    for (int attempt = 0;; attempt++) {
        pthread_mutex_lock(&g_zone_db_rebuild_lock);
        dbreg_view_t *rv = dbreg_view_get(view, false);
        dbreg_zone_t *z = rv ? dbreg_find(rv, zone, zdir_name_hash(zone)) : NULL;
        const dbdir_ops_t *dops = dbdir();
        dbdir_rec_t drec;
        int gr = !z && dops ? rec_get_locked(dops, view, zone, &drec) : 0;
        if (gr < 0) {                                                  /* (a cell of the store is being written: not now) */
            pthread_mutex_unlock(&g_zone_db_rebuild_lock);
            if (attempt >= REC_BUSY_TRIES) return DBREG_FETCH_BUSY;
            rec_busy_pause();
            continue;
        }
        if (gr > 0) {      /* 0.7 S3: a zone of the store that is not in memory: an element for the fetch (the lock is held; rec_get() does not take it) */
            if (!rv) rv = dbreg_view_get(view, true);
            z = rv ? store_elem_make_locked(rv, view, zone, &drec) : NULL;
            if (z) rc = DBREG_FETCH_STARTED;
            pthread_mutex_unlock(&g_zone_db_rebuild_lock);
            return rc;
        }
        if (z && !(z->flags & ZDIR_F_DELETED)) {
            if (zdir_entry(z)) {
                rc = DBREG_FETCH_RESIDENT;
            } else if (atomic_load_explicit(&z->state, memory_order_relaxed) == ZDIR_ST_LOADING) {
                rc = DBREG_FETCH_BUSY;
            } else {
                atomic_store_explicit(&z->state, ZDIR_ST_LOADING, memory_order_release);
                rc = DBREG_FETCH_STARTED;
            }
        }
        pthread_mutex_unlock(&g_zone_db_rebuild_lock);
        return rc;
    }
}

void dbreg_fetch_end(const char *view, const char *zone) {
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, zone, zdir_name_hash(zone)) : NULL;
    if (z && !zdir_entry(z) && atomic_load_explicit(&z->state, memory_order_relaxed) == ZDIR_ST_LOADING) {
        if ((z->kind & ZDIR_K_STORED) && z->last_result == DBREG_APPLIED) store_elem_drop_locked(rv, z);      /* (a zone of the store that is not in memory has no element) */
        else atomic_store_explicit(&z->state, refused_has(rv, zone) ? ZDIR_ST_REFUSED : ZDIR_ST_ABSENT, memory_order_release);      /* (a refused zone that was read again, to no end: refused still) */
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
}

void dbreg_fetch_refused(const char *view, const char *zone, bool has, int64_t source_id, uint32_t serial, const char *reason) {
    if (dbdir()) return;
    bool noted = false;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, zone, zdir_name_hash(zone)) : NULL;
    const uint8_t st = z ? atomic_load_explicit(&z->state, memory_order_relaxed) : ZDIR_ST_ERROR;
    if (z && !zdir_entry(z) && !(z->flags & ZDIR_F_DELETED) && (st == ZDIR_ST_ABSENT || st == ZDIR_ST_REFUSED) && has && z->source_id == source_id && zdir_serial(z) == serial) {
        atomic_store_explicit(&z->state, ZDIR_ST_REFUSED, memory_order_release);
        z->last_result = DBREG_REJECTED;                /* (a zone that came as a summary was taken for good until now) */
        refused_note_locked(rv, z);
        noted = true;
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    if (noted) dbreg_err_note_st(view, zone, 0xFFFFFFFFu, 0, reason && reason[0] ? reason : "rejected");
}

#ifdef KARIDNS_UNIT_TEST
/* tests (review #279, 1): the zone has a fetch of its data on its way (LOADING) and no data in memory */
bool dbreg_test_loading(const char *view, const char *zone) {
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, zone, zdir_name_hash(zone)) : NULL;
    const bool r = z && !zdir_entry(z) && atomic_load_explicit(&z->state, memory_order_relaxed) == ZDIR_ST_LOADING;
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return r;
}
#endif

/* The entry of a zone, held (a reference and active_axfr: the cache manager does not take it out of memory) until xfr_entry_release(): the store's write-through keeps the
 * version it copies alive this way.  NULL: no entry. */
zone_db_entry_t *dbreg_pin_entry(const char *view, const char *zone) {
    zone_db_entry_t *e = NULL;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, zone, zdir_name_hash(zone)) : NULL;
    if (z && !(z->flags & ZDIR_F_DELETED) && (e = zdir_entry(z)) != NULL) xfr_entry_hold(e);
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return e;
}

void dbreg_keep_in_memory(const char *view, const char *zone) {
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, zone, zdir_name_hash(zone)) : NULL;
    if (z && zdir_entry(z)) {
        z->flags |= ZDIR_F_PIN;
        pin_charge_set_locked(z, zdir_entry(z));
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
}

static _Atomic(void (*)(int)) g_evict_hook;
void dbreg_set_evict_hook(void (*cb)(int reason)) { atomic_store_explicit(&g_evict_hook, cb, memory_order_release); }
static _Thread_local int t_evict_reason;      /* DBREG_EVICT_*: why the thread that is evicting does it (set by the cache round and by room on demand) */

bool dbreg_apply_summary(const char *view, const char *zone, int64_t source_id, uint32_t serial, bool has_timers, uint32_t refresh,
                         uint32_t retry, uint32_t expire) {
    bool applied = false;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, zone, zdir_name_hash(zone)) : NULL;
    if (z && !(z->flags & ZDIR_F_DELETED) && !zdir_entry(z) && z->source_id == source_id) {     /* (a zone in memory is the newer truth) */
        if (z->digest && z->last_result == DBREG_APPLIED && zdir_serial(z) != serial && !z->shadowed) z->flags |= ZDIR_F_NOTIFY_DUE;      /* (as in dbreg_commit_cold()) */
        zdir_set_serial_locked(z, serial);
        if (has_timers) {
            /* the same values a zone in memory has: the zone parser takes 0..4294967295 for these fields and parse_ttl_value() (what the
             * install of the data stores) rounds a value with the top bit set down to 2147483647 (RFC 8767 4) */
            z->refresh = refresh > 2147483647u ? 2147483647u : refresh;
            z->retry = retry > 2147483647u ? 2147483647u : retry;
            z->expire = expire > 2147483647u ? 2147483647u : expire;
        }
        z->last_result = DBREG_APPLIED;
        applied = true;
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return applied;
}

bool dbreg_zone_version(const char *view, const char *zone, int64_t *source_id, uint32_t *serial) {
    bool found = false;
    for (int attempt = 0;; attempt++) {
        bool busy = false;
        pthread_mutex_lock(&g_zone_db_rebuild_lock);
        dbreg_view_t *rv = dbreg_view_get(view, false);
        dbreg_zone_t *z = rv ? dbreg_find(rv, zone, zdir_name_hash(zone)) : NULL;
        if (z && !(z->flags & ZDIR_F_DELETED)) {
            *source_id = z->source_id;
            *serial = zdir_serial(z);
            found = true;
        } else if (!z && dbdir()) {                               /* 0.7 S3: a zone of the store that is not in memory */
            dbdir_rec_t r;
            const int gr = rec_get_locked(dbdir(), view, zone, &r);
            if (gr > 0) {
                *source_id = r.source_id;
                *serial = r.serial;
                found = true;
            } else if (gr < 0) {
                busy = true;
            }
        }
        pthread_mutex_unlock(&g_zone_db_rebuild_lock);
        if (!busy || attempt >= REC_BUSY_TRIES) return found;
        rec_busy_pause();
    }
}

/* What a batch summary (the loader thinks the Backend has no data of the zone) means for a zone that has its data here: DBREG_SUM_NONE (no data: the
 * summary is applied as it is), DBREG_SUM_SAME (the data is the version the summary describes: same source id and serial) or DBREG_SUM_DIFFERS (the data
 * is another version: the loader is told to send the zone whole, and what is here keeps serving until the new version is installed). */
int dbreg_summary_check(const char *view, const char *zone, int64_t source_id, uint32_t serial) {
    int rc = DBREG_SUM_NONE;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, zone, zdir_name_hash(zone)) : NULL;
    if (z && !(z->flags & ZDIR_F_DELETED)) {
        if (zdir_entry(z))
            rc = (z->source_id == source_id && zdir_serial(z) == serial) ? DBREG_SUM_SAME : DBREG_SUM_DIFFERS;
        else if (atomic_load_explicit(&z->state, memory_order_relaxed) == ZDIR_ST_LOADING)
            /* A fetch is on its way and brings a version nobody can name yet.  A summary of the version the directory has is applied as it is (it brings the apex;
             * answering SEND_BODY to it had the body sent, which is left out again - NOT_RESIDENT - and so a summary again, round after round until the fetch ended).
             * Another version: the loader sends the zone whole, as for a zone that has its data. */
            rc = (z->source_id == source_id && zdir_serial(z) == serial) ? DBREG_SUM_NONE : DBREG_SUM_DIFFERS;
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return rc;
}

/* The element's apex block is replaced by `apex` (may be NULL); the old one goes with the garbage of the next retired snapshot.  The lock is held.
 * false: no memory for the garbage entry, nothing was changed. */
static bool apex_replace_locked(dbreg_zone_t *z, zdir_apex_t *apex) {
    zdir_apex_t *old = atomic_load_explicit(&z->apex, memory_order_relaxed);
    zdir_gent_t *gent = old ? malloc(sizeof(*gent)) : NULL;
    if (old && !gent) return false;
    atomic_store_explicit(&z->apex, apex, memory_order_release);
    if (old) {
        gent->entry = NULL;
        gent->sh_old = NULL;
        gent->apex_old = old;
        gent->served = false;
        garb_ent_push_locked(gent);
    }
    return true;
}

bool dbreg_set_apex(const char *view, const char *zone, int64_t source_id, uint32_t serial, zdir_apex_t *apex) {
    bool taken = false;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, zone, zdir_name_hash(zone)) : NULL;
    if (z && !(z->flags & ZDIR_F_DELETED) && !zdir_entry(z) && z->source_id == source_id) {
        if (apex) apex->serial = serial;
        taken = apex_replace_locked(z, apex) && apex != NULL;
        if (taken) z->flags &= (uint16_t)~ZDIR_F_NOAPEX;
        if (z->flags & ZDIR_F_NOTIFY_DUE) (void)nrn_queue_locked(z, rv->name);       /* the serial changed and this is the summary of the new version, with its apex (or without one: also-notify still applies) */
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return taken;
}

/* A summary of this version came without any apex: the loader cannot give one (more than 8 NS names or more than 8 addresses for a name, location tags or tinydns
 * attributes, no usable SOA, no apex in the driver).  The walk after a reload does not ask for it again until the serial changes. */
void dbreg_note_no_apex(const char *view, const char *zone, int64_t source_id) {
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, zone, zdir_name_hash(zone)) : NULL;
    if (z && !(z->flags & ZDIR_F_DELETED) && !zdir_entry(z) && z->source_id == source_id) z->flags |= ZDIR_F_NOAPEX;
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
}

/* ---- D1a step 6 (design 12-12): which zones keep an apex, and the apex of a zone that leaves memory ---- */

/* Does a zone keep the apex of its summary: it sends NOTIFY or has secondaries (an SOA question comes from a secondary that polls, or from a tool that
 * checks one).  A zone with `notify no` and no allow-transfer has none, and its SOA question reads the zone.  sh: the zone's settings (NULL: none).  One
 * predicate for the summary of a batch, the summary of a fetch, the zone that leaves memory and the walk after a reload. */
bool dbreg_apex_wanted_cfg(const server_config_t *cfg, const char *view, const char *zone, const zone_ext_shared_t *sh) {
    zone_config_t zc;
    memset(&zc, 0, sizeof(zc));
    zc.domain = (char *)zone;
    zc.ext = sh ? (zone_ext_t *)&sh->ext : NULL;
    return !cfg || notify_mode_effective(cfg, &zc, view) != NOTIFY_MODE_NO || (sh && sh->ext.allow_transfer_count > 0);
}

bool dbreg_apex_notify_ns_wanted(const char *view, const char *zone, const zone_ext_shared_t *sh) {
    zone_config_t zc;
    memset(&zc, 0, sizeof(zc));
    zc.domain = (char *)zone;
    zc.ext = sh ? (zone_ext_t *)&sh->ext : NULL;
    rcu_aux_read_lock();
    server_config_t *cfg = acquire_config_snapshot();
    notify_mode_t m = cfg ? notify_mode_effective(cfg, &zc, view) : NOTIFY_MODE_YES;
    release_config_snapshot(cfg);
    rcu_aux_read_unlock();
    return m == NOTIFY_MODE_YES || m == NOTIFY_MODE_PRIMARY_ONLY;
}
bool dbreg_apex_wanted(const char *view, const char *zone, const zone_ext_shared_t *sh) {
    rcu_aux_read_lock();
    server_config_t *cfg = acquire_config_snapshot();
    bool wanted = dbreg_apex_wanted_cfg(cfg, view, zone, sh);
    release_config_snapshot(cfg);
    rcu_aux_read_unlock();
    return wanted;
}

/* The settings the registry kept for a zone that has no data in memory, one reference to give back (zone_ext_shared_unref()); NULL: none, or no such zone. */
zone_ext_shared_t *dbreg_settings_ref(const char *view, const char *zone) {
    zone_ext_shared_t *sh = NULL;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, zone, zdir_name_hash(zone)) : NULL;
    if (z) sh = zone_ext_shared_ref(zdir_settings(z, NULL));
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return sh;
}

/* the length of the wire name at p (RFC 1035 3.1) without compression, 0 if it is not one (a pointer, a label over 63 octets, over 255 octets in all, cut) */
static size_t apex_wire_name_len(const uint8_t *p, size_t len) {
    size_t i = 0;
    while (i < len) {
        uint8_t l = p[i];
        if (l == 0) return i + 1;
        if (l > 63 || i + 1 + l >= len || i + 1 + l >= 255) return 0;
        i += 1 + (size_t)l;
    }
    return 0;
}

/* The apex block from the image of a zone that leaves memory: the same SOA and NS RRs the zone answers with, so the SOA question that comes next is
 * answered from them and the zone is not fetched for it.  NULL: the zone cannot be described this way (several SOA RRs, a restricted or raw RR,
 * tinydns time stamps or locations, more than ZDIR_APEX_NS_MAX NS RRs), or out of memory. */
static zdir_apex_t *apex_from_image(const zone_image_t *img) {
    if (!img || img->apex_name == ZONE_IMAGE_NONE || (img->flags & (ZONE_IMAGE_F_TINYDNS | ZONE_IMAGE_F_VIEW | ZONE_IMAGE_F_SOA_ATTR))) return NULL;
    const uint32_t aid = img->apex_name;
    uint32_t soa = zone_image_rrset_next(img, aid, 6, zone_image_name_first_rr(img, aid));
    if (soa == ZONE_IMAGE_NONE || zone_image_rrset_next(img, aid, 6, soa + 1) != ZONE_IMAGE_NONE) return NULL;
    if (zone_image_rr_class(img, soa) != 1 || (zone_image_rrs(img)[soa].flags & ZONE_IMAGE_RR_RAW) || zone_image_rr_ext(img, soa)) return NULL;
    const uint8_t *rd = zone_image_rr_rdata(img, soa);
    size_t rl = zone_image_rr_rdlen(img, soa);
    size_t ml = rd ? apex_wire_name_len(rd, rl) : 0, rnl = ml ? apex_wire_name_len(rd + ml, rl - ml) : 0;
    if (!rnl || rl != ml + rnl + 20) return NULL;
    const uint8_t *nm = rd + ml + rnl;
    uint32_t nums[5];
    for (int i = 0; i < 5; i++) nums[i] = ((uint32_t)nm[4 * i] << 24) | ((uint32_t)nm[4 * i + 1] << 16) | ((uint32_t)nm[4 * i + 2] << 8) | nm[4 * i + 3];
    uint32_t ns_rr[ZDIR_APEX_NS_MAX], ns_ttl = 0;
    size_t ns_len = 0, n = 0;
    for (uint32_t k = zone_image_rrset_next(img, aid, 2, zone_image_name_first_rr(img, aid)); k != ZONE_IMAGE_NONE;
         k = zone_image_rrset_next(img, aid, 2, k + 1)) {
        const uint8_t *t = zone_image_rr_rdata(img, k);
        size_t tl = zone_image_rr_rdlen(img, k);
        if (n == ZDIR_APEX_NS_MAX || zone_image_rr_class(img, k) != 1 || (zone_image_rrs(img)[k].flags & ZONE_IMAGE_RR_RAW) || zone_image_rr_ext(img, k) || !t ||
            apex_wire_name_len(t, tl) != tl)
            return NULL;
        ns_ttl = n == 0 || zone_image_rr_ttl(img, k) < ns_ttl ? zone_image_rr_ttl(img, k) : ns_ttl;      /* (RFC 2181 5.2: the RRset has the lowest TTL; the image harmonizes it too) */
        ns_rr[n++] = k;
        ns_len += tl;
    }
    if (n == 0) return NULL;
    /* the glue: the addresses the zone adds to Additional for an NS target inside the zone (append_glue_records()): a target that carries the prelinked-glue flag
     * gets its A and AAAA RRs in the order of the zone, any other the A RRset and then the AAAA RRset; more than ZDIR_APEX_GLUE_PER_NS of them is no apex */
    uint8_t gl[ZDIR_APEX_GLUE_MAX];
    size_t gl_len = 0;
    const char *apex_text = zone_image_name_text(img, aid);
    for (size_t i = 0; i < n && apex_text; i++) {
        char tg[DNS_NAME_TEXT_SIZE];
        if (zone_image_rr_target(img, ns_rr[i], tg, sizeof(tg)) != 0) return NULL;
        if (!domain_name_is_at_or_below(tg, apex_text)) continue;
        uint32_t tid = zone_image_find_name(img, tg);
        if (tid == ZONE_IMAGE_NONE) continue;
        const bool prelinked = (zone_image_name_flags(img, tid) & ZONE_IMAGE_NAME_GLUE) != 0;
        size_t per = 0;
        for (int pass = 0; pass < (prelinked ? 1 : 2); pass++) {
            const uint32_t first = zone_image_name_first_rr(img, tid), end = first + zone_image_name_rr_count(img, tid);
            for (uint32_t k = first; k < end; k++) {
                const uint16_t ty = zone_image_rr_type(img, k);
                if (ty != 1 && ty != 28) continue;
                if (!prelinked && ty != (pass == 0 ? 1 : 28)) continue;
                const size_t al = ty == 1 ? 4 : 16;
                if (zone_image_rr_class(img, k) != 1 || (zone_image_rrs(img)[k].flags & ZONE_IMAGE_RR_RAW) || zone_image_rr_rdlen(img, k) != al ||
                    !zone_image_rr_rdata(img, k) || zone_image_rr_ext(img, k) || ++per > ZDIR_APEX_GLUE_PER_NS || gl_len + 6 + al > sizeof(gl))
                    return NULL;
                const uint32_t ttl = zone_image_rr_ttl(img, k);
                gl[gl_len++] = (uint8_t)i;
                gl[gl_len++] = (uint8_t)ty;
                gl[gl_len++] = (uint8_t)(ttl >> 24);
                gl[gl_len++] = (uint8_t)(ttl >> 16);
                gl[gl_len++] = (uint8_t)(ttl >> 8);
                gl[gl_len++] = (uint8_t)ttl;
                memcpy(gl + gl_len, zone_image_rr_rdata(img, k), al);
                gl_len += al;
            }
        }
    }
    zdir_apex_t *a = malloc(sizeof(*a) + ml + rnl + ns_len + gl_len);
    if (!a) return NULL;
    a->serial = nums[0];
    a->soa_ttl = zone_image_rr_ttl(img, soa);
    a->refresh = nums[1];
    a->retry = nums[2];
    a->expire = nums[3];
    a->minimum = nums[4];
    a->ns_ttl = ns_ttl;
    a->mname_len = (uint16_t)ml;
    a->rname_len = (uint16_t)rnl;
    a->ns_len = (uint16_t)ns_len;
    a->glue_len = (uint16_t)gl_len;
    a->naddr_len = 0;                    /* (an image holds no address of a name outside the zone: a NOTIFY looks in the zone that holds the name, or the next summary brings them) */
    a->n_ns = (uint8_t)n;
    a->from_image = 1;
    memcpy(a->data, rd, ml + rnl);
    uint8_t *w = a->data + ml + rnl;
    for (size_t i = 0; i < n; i++) {
        memcpy(w, zone_image_rr_rdata(img, ns_rr[i]), zone_image_rr_rdlen(img, ns_rr[i]));
        w += zone_image_rr_rdlen(img, ns_rr[i]);
    }
    if (gl_len) memcpy(w, gl, gl_len);
    return a;
}

bool dbreg_warm_mark(const char *view, const char *zone) {
    bool added = false;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, zone, zdir_name_hash(zone)) : NULL;
    if (z && !(z->flags & (ZDIR_F_DELETED | ZDIR_F_WARM))) {
        z->flags |= ZDIR_F_WARM;
        added = true;
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return added;
}

bool dbreg_warm_take(const char *view, const char *zone, bool *whole) {
    bool wanted = false;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, zone, zdir_name_hash(zone)) : NULL;
    if (z) {
        z->flags &= (uint16_t)~ZDIR_F_WARM;
        /* a pinned zone is read whole; any other zone in the list is there for its apex (the summary): it is asked for if it has none */
        const bool pin = (z->flags & ZDIR_F_PIN) != 0;
        wanted = !(z->flags & ZDIR_F_DELETED) && !zdir_entry(z) && (pin || !atomic_load_explicit(&z->apex, memory_order_relaxed));
        if (whole) *whole = pin;
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return wanted;
}

/* A zone of the hot list (design 8.4) leaves the warm list: true when it is worth reading whole (no data in memory, a version the loader has, not hidden by a
 * zone of karidns.conf or a catalog member, not deleted).  False: nothing to read (it was read meanwhile by a query, or it is gone). */
bool dbreg_warm_take_hot(const char *view, const char *zone) {
    bool wanted = false;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, zone, zdir_name_hash(zone)) : NULL;
    if (z) {
        z->flags &= (uint16_t)~ZDIR_F_WARM;
        wanted = !(z->flags & ZDIR_F_DELETED) && !z->shadowed && !zdir_entry(z) && z->digest != NULL &&
                 atomic_load_explicit(&z->state, memory_order_relaxed) == ZDIR_ST_ABSENT;
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return wanted;
}

/* ---- D1a step 5: the data of a DB zone leaves memory (design 8.2) ---- */
static _Atomic uint64_t g_evictions;

static _Atomic(void (*)(void)) g_pending_notify;
void dbreg_set_pending_notify(void (*cb)(void)) { atomic_store_explicit(&g_pending_notify, cb, memory_order_release); }

/* Nothing is ever sent for a change of the zone: `notify no`, or `notify explicit` with an empty also-notify list */
static bool notify_off(const char *view, const char *zone, const zone_ext_shared_t *sh) {
    zone_config_t zc;
    memset(&zc, 0, sizeof(zc));
    zc.domain = (char *)zone;
    zc.ext = sh ? (zone_ext_t *)&sh->ext : NULL;
    rcu_aux_read_lock();
    server_config_t *cfg = acquire_config_snapshot();
    const notify_target_t *an = NULL;
    const notify_mode_t m = cfg ? notify_mode_effective(cfg, &zc, view) : NOTIFY_MODE_YES;
    const bool off = m == NOTIFY_MODE_NO || (m == NOTIFY_MODE_EXPLICIT && also_notify_effective(cfg, &zc, view, &an) == 0);
    release_config_snapshot(cfg);
    rcu_aux_read_unlock();
    return off;
}
/* the apex of the version the entry serves (NULL: none can be made of it, or no memory) */
static zdir_apex_t *notify_apex_of(const zone_db_entry_t *e) {
    rcu_aux_read_lock();
    const zone_version_t *const a = atomic_load_explicit(&e->rcu.active, memory_order_acquire);
    zdir_apex_t *ap = a ? apex_from_image(a->image) : NULL;
    rcu_aux_read_unlock();
#ifdef KARIDNS_UNIT_TEST
    if (atomic_load(&dbreg_test_notify_noapex) > 0) {
        atomic_fetch_sub(&dbreg_test_notify_noapex, 1);
        free(ap);
        ap = NULL;
    }
#endif
    return ap;
}
/* The zone leaves memory (the registry's lock and the entry's writer lock are held; nothing else refuses it): the NOTIFY that its entry was asked for (a mark that the control thread's next
 * tick, or the end of notify-delay, would have taken) and the time of notify-delay go into the table of the zones that are not in memory; a NOTIFY that waits there already gets the apex and the settings of the
 * version that leaves.  A zone that is not served any more ("database none;") or that sends no NOTIFY leaves nothing behind.  No place, or no apex to send it from: the NOTIFY of a zone of the store is owed
 * (owed_set()), that of an element of the heap directory is deferred; without an apex the latter stays until the next tick, which sends it from memory (false: not now).  The damaged image of a zone (damaged) is
 * not read for the apex. */
static bool notify_leaves_locked(const dbreg_view_t *rv, dbreg_zone_t *z, zone_db_entry_t *e, bool damaged) {
    const bool stored = (z->kind & ZDIR_K_STORED) != 0;
    const bool nothing = z->shadowed || notify_off(rv->name, z->name, store_entry_settings(e));
    bool wants = !nothing && atomic_load_explicit(&e->notify_now, memory_order_acquire);
    if (!nothing && !wants && atomic_load_explicit(&g_nlater_n, memory_order_relaxed)) {
        pthread_mutex_lock(&g_nlater_lock);
        const int i = nlater_find(rv->name, z->name, z->hash);
        wants = i >= 0 && g_nlater[i].send;
        pthread_mutex_unlock(&g_nlater_lock);
    }
    zdir_apex_t *ap = wants && !damaged ? notify_apex_of(e) : NULL;
    zone_ext_shared_t *sh = ap ? zone_ext_shared_ref(store_entry_settings(e)) : NULL;
    zone_x_t *const x = wants ? zone_x_need(e) : zone_x(e);     /* (it says that the entry has left, to a control thread that came upon it just before) */
    const time_t now = time(NULL);
    bool goes = true, lost = false;
    pthread_mutex_lock(&g_nlater_lock);
    const bool send = !nothing && atomic_load_explicit(&e->notify_now, memory_order_acquire);
    const time_t at = atomic_load_explicit(&zone_xr(e)->notify_next, memory_order_relaxed);
    int i = -1;
    if (send || (!nothing && at > now)) {
        if (!send || ap) i = nlater_put(rv->name, z->name, at, ap, sh);
    } else if (ap) {
        i = nlater_find(rv->name, z->name, z->hash);
        if (i >= 0) nlater_what(i, ap, sh);
    }
    if (i >= 0) {
        ap = NULL;
        sh = NULL;
        if (send) nlater_wait(i);
    } else if (send && stored) {
        lost = !owed_set(z->zid);
    } else if (send && ap) {
        z->flags |= ZDIR_F_NOTIFY_DEFER;
        atomic_store_explicit(&g_nrn_overflow, true, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_nrn_dropped, 1, memory_order_relaxed);
    } else if (send) {
        goes = false;
        if (x) atomic_store_explicit(&x->notify_next, 0, memory_order_relaxed);
    }
    if (goes) {
        atomic_store_explicit(&e->notify_now, false, memory_order_release);
        if (x) x->notify_left = true;
    }
    pthread_mutex_unlock(&g_nlater_lock);
    free(ap);
    zone_ext_shared_unref(sh);
    if (!goes) atomic_fetch_add_explicit(&g_zone_notify_pending, 1, memory_order_release);      /* (the next tick looks at the marks) */
    if (lost) syslog(LOG_WARNING, "[Notify] zone '%s' (view '%s'): no NOTIFY is sent: it leaves memory and there is no memory to remember it (the secondaries find the change at their next refresh)", z->name, rv->name);
    return goes;
}
/* A zone of the store has come into memory, or a version of it into the store alone (the registry's lock is held): its NOTIFY goes into the table, with what it is sent from.  No place, or no apex: false. */
static bool notify_table_locked(const char *view, const char *name, zdir_apex_t *ap, zone_ext_shared_t *shared) {
    if (!ap) return false;
    zone_ext_shared_t *const sh = zone_ext_shared_ref(shared);
    pthread_mutex_lock(&g_nlater_lock);
    const int i = nlater_put(view, name, 0, ap, sh);
    if (i >= 0) nlater_wait(i);
    pthread_mutex_unlock(&g_nlater_lock);
    if (i >= 0) return true;
    free(ap);
    zone_ext_shared_unref(sh);
    return false;
}
/* A version with the same serial went into the store alone: a NOTIFY of the zone that waits is sent from its apex and settings (another also-notify list, other name servers), or not at all (off: `notify no`) */
static void notify_table_renew(const char *view, const char *name, const zone_image_t *img, zone_ext_shared_t *shared, bool off) {
    if (atomic_load_explicit(&g_nlater_n, memory_order_relaxed) == 0) return;
    const uint32_t h = zdir_name_hash(name);
    pthread_mutex_lock(&g_nlater_lock);
    int i = nlater_find(view, name, h);
    const bool waits = i >= 0 && g_nlater[i].send;
    if (waits && off) nlater_free(i);
    pthread_mutex_unlock(&g_nlater_lock);
    if (!waits || off) return;
    zdir_apex_t *ap = apex_from_image(img);                /* (NULL: the zone is brought in for its NOTIFY, with the settings it has then) */
    zone_ext_shared_t *sh = ap ? zone_ext_shared_ref(shared) : NULL;
    pthread_mutex_lock(&g_nlater_lock);
    i = nlater_find(view, name, h);
    if (i >= 0 && g_nlater[i].send) {
        nlater_what(i, ap, sh);
        ap = NULL;
        sh = NULL;
    }
    pthread_mutex_unlock(&g_nlater_lock);
    free(ap);
    zone_ext_shared_unref(sh);
}
/* the zone z has been attached: is its NOTIFY owed?  It goes into the table; without an apex the entry has the mark (and the control thread is told at its next tick) */
static void notify_owed_attached_locked(const char *view, const dbreg_zone_t *z, zone_db_entry_t *e) {
    if (atomic_load_explicit(&g_owed_n, memory_order_relaxed) == 0) return;
    pthread_mutex_lock(&g_nlater_lock);
    const bool owed = owed_take(z->zid);
    pthread_mutex_unlock(&g_nlater_lock);
    if (!owed || z->shadowed || notify_off(view, z->name, store_entry_settings(e))) return;
    zdir_apex_t *const ap = notify_apex_of(e);
    if (!ap) {
        zone_notify_request(e);
    } else if (!notify_table_locked(view, z->name, ap, store_entry_settings(e))) {
        pthread_mutex_lock(&g_nlater_lock);
        (void)owed_set(z->zid);
        pthread_mutex_unlock(&g_nlater_lock);
    }
}
/* Take the data of z out of memory; the element stays in the directory (state ABSENT, entry NULL), its digest, serial and SOA timers stay.  The
 * lock is held.  Returns the bytes the zone's version held (at least 1), or 0: the zone cannot be evicted now (not a primary DB zone of its own
 * view, pinned, not in the index yet, a transfer is reading it, its writer lock is busy).
 * The entry is not freed here: a reader of the index may hold it, and so may a control command with a retained snapshot.  Its reference goes
 * with the replaced-entry list (rv->repl) to the garbage of the snapshot that the next delta retires, and is given back when that snapshot is
 * drained, exactly as a replaced entry's is.  Until then the version's bytes are in the retired total (not the resident one), and in g_evict_inflight. */
static uint64_t store_detach_locked(dbreg_view_t *rv, dbreg_zone_t *z);
static uint64_t dbreg_evict_locked(dbreg_view_t *rv, dbreg_zone_t *z) {
    if (z->kind & ZDIR_K_STORED) return store_detach_locked(rv, z);          /* 0.7 S3: a zone of the store leaves memory: the record stays, the element goes (no snapshot is published) */
    zone_db_entry_t *e = zdir_entry(z);
    if (!e || e->source != ZONE_SRC_DB || e->is_secondary || e->is_catalog_member || zone_xr(e)->catalog_member_count > 0 || zdir_hide_keeps(z) ||
        (z->kind & (ZDIR_K_SHARED | ZDIR_K_STATIC | ZDIR_K_BORROWED)) || (z->flags & (ZDIR_F_PIN | ZDIR_F_DELETED | ZDIR_F_GARB | ZDIR_F_BUSY)) || ((z->flags & ZDIR_F_NOTIFY_DEFER) && !nlater_is_full()) || (z->sig_hold & ZDIR_SIG_MEM) ||      /* (sig_hold: signer-wait keeps the version; NOTIFY_DEFER: the ring was full, the sweep has not queued its NOTIFY yet; the apex made from the image would lack the NS addresses of the loader) */
        atomic_load_explicit(&z->state, memory_order_relaxed) != ZDIR_ST_RESIDENT || e->evicted_bytes)
        return 0;
    if (!z->shadowed && zdir_lookup(dbreg_active_dir_locked(rv->name), z->name) != z) return 0;      /* (one that "database none;" hides is in no index) */
    if (!nlater_is_full() && nrn_pending_locked(rv->name, z->name)) return 0;       /* its NOTIFY is queued: sent from the apex it has, not from one made out of the image */
    if (atomic_load_explicit(&e->active_axfr, memory_order_acquire) > 0 || atomic_load_explicit(&e->is_transferring, memory_order_acquire)) return 0;
    /* more than the registry's reference: a zone { in-view } of another view shares the entry (it would go on serving it), or an object of the entry
     * waits on the retire stack; not now */
    if (atomic_load_explicit(&e->snapshot_refs, memory_order_acquire) != 1) return 0;
    zdir_gent_t *gent = malloc(sizeof(*gent));
    if (!gent) return 0;
    if (pthread_mutex_trylock(&e->writer_lock) != 0) {         /* an UPDATE, a transfer or a settings change is working on it */
        free(gent);
        return 0;
    }
    if (atomic_load_explicit(&e->updated, memory_order_relaxed)) {      /* a dynamic UPDATE changed it: only the memory has the change (design 7: pinned until the database's version replaces it) */
        pthread_mutex_unlock(&e->writer_lock);
        free(gent);
        return 0;
    }
    if (!notify_leaves_locked(rv, z, e, false)) {
        pthread_mutex_unlock(&e->writer_lock);
        free(gent);
        return 0;
    }
    e->evicted = true;                                 /* (writer_lock is held) an UPDATE that waited for the lock sees it and does not change this entry */
    /* 0.7 B2: the IXFR differences of the zone are not served while the zone is out of memory (nor are they needed when it comes back: a new entry has none),
     * and what they hold counts as resident; they go now, not with the entry (which waits for the garbage of a snapshot).  A transfer that holds one keeps it
     * until it is over (reference count); writer_lock before the history's lock is the order compute_ixfr_diff() takes them in. */
    ixfr_history_reset(e);
    atomic_fetch_add_explicit(&g_gone_queries, zone_ctr_get(e, ZCTR_QUERIES), memory_order_relaxed);
    zone_version_t *a = atomic_load_explicit(&e->rcu.active, memory_order_acquire);
    uint64_t bytes = (a && a->counted) ? a->bytes : 0;
    const uint64_t fixed = bytes ? atomic_load_explicit(&e->fixed_charged, memory_order_relaxed) : 0;      /* (0.7 B1: the entry's own cost leaves memory with the version) */
    bytes += fixed;
    /* the settings the zone's allow-query is read from while its data is out (zdir_elem_t.sh) */
    const zone_config_t *dc = atomic_load_explicit(&e->dbcfg, memory_order_acquire);
    zone_ext_shared_t *nsh = (dc && dc->ext_shared) ? (zone_ext_shared_t *)dc->ext : NULL;
    bool seen;
    zone_ext_shared_t *osh = zdir_settings(z, &seen);
    gent->sh_old = NULL;
    gent->apex_old = NULL;
    if (nsh != osh || !seen) {
        if (nsh) zone_ext_shared_ref(nsh);
        atomic_store_explicit(&z->sh, zdir_settings_word(nsh), memory_order_release);
        gent->sh_old = osh;
        gent->apex_old = NULL;
    }
    /* the apex of the zone (design 12-12), from the image that leaves: the SOA question that comes next is answered from it and the zone is not fetched */
    if (a && a->image && !atomic_load_explicit(&z->apex, memory_order_relaxed) && dbreg_apex_wanted(rv->name, z->name, nsh)) {
        zdir_apex_t *ap = apex_from_image(a->image);
        if (ap && ap->serial == zdir_serial(z) && apex_replace_locked(z, ap)) ap = NULL;
        free(ap);
    }
    atomic_store_explicit(&z->entry, NULL, memory_order_release);
    atomic_store_explicit(&z->state, ZDIR_ST_ABSENT, memory_order_release);
    pin_charge_set_locked(z, NULL);
    const bool had_alias = (z->flags & ZDIR_F_ALIAS) != 0 || (a && a->image && (a->image->flags & ZONE_IMAGE_F_ALIAS));
    if (bytes) {
        a->counted = false;
        zone_bytes_resident_add(ZBYTES_DB, -(int64_t)bytes);       /* (the version and the entry's share; free_zone_db_entry() gives back what is in evicted_bytes) */
        zone_bytes_retired_add(ZBYTES_DB, (int64_t)bytes);
        e->evicted_bytes = bytes;
        atomic_fetch_add_explicit(&g_evict_inflight, (int64_t)bytes, memory_order_relaxed);
    } else {
        e->evicted_bytes = 0;
    }
    gent->entry = e;
    gent->served = false;
    gent->next = rv->repl;
    rv->repl = gent;
    rv->n_repl++;
    atomic_fetch_add_explicit(&g_dbreg_pending, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_evictions, 1, memory_order_relaxed);
    pthread_mutex_unlock(&e->writer_lock);
    /* 0.7 M3, debug 2: memory-limit took this zone out of memory */
    logev_post(LOGC_DATABASE, 2, NULL, 0, "[DB] zone '%s' (view '%s') taken out of memory by memory-limit: %llu bytes, %llu queries since it came in", z->name,
               rv->name, (unsigned long long)bytes, (unsigned long long)zone_ctr_get(e, ZCTR_QUERIES));
    /* 0.7 B2: the element is in the index with no entry from here on: the ALIAS targets of the zone are not wanted any more.  No snapshot changes now, so
     * the scan of the alias thread is asked for here (it used to notice a new snapshot pointer). */
    if (had_alias) alias_notify();
    void (*eh)(int) = atomic_load_explicit(&g_evict_hook, memory_order_acquire);
    if (eh) eh(t_evict_reason);                        /* 0.7 store S2: the counters of `karictl store` (dns_store_status.h) */
    void (*notify)(void) = atomic_load_explicit(&g_pending_notify, memory_order_acquire);
    if (notify) notify();                              /* the ingest thread publishes the delta (and so retires the entry) */
    return bytes ? bytes : 1;
}

/* 0.7 store S3: the zone of the store that is in memory leaves it (the cache manager, room on demand, an operator).  The conditions are those of dbreg_evict_locked(); the
 * record stays in the store, so nothing is lost and the next query attaches the zone again.  The element leaves the attach table and the registry; it and the entry are retired by
 * the epoch RCU (no snapshot is published, nothing is queued for a delta).  Per-zone state that does not outlive the entry: the counters go into the total of the zones that
 * left (g_gone_queries, design 6.1).  The lock is held.  Returns the bytes the version held (at least 1), or 0: not now. */
static uint64_t store_detach_x_locked(dbreg_view_t *rv, dbreg_zone_t *z, bool force, bool unattached);
static uint64_t store_detach_locked(dbreg_view_t *rv, dbreg_zone_t *z) { return store_detach_x_locked(rv, z, false, false); }
/* force: the pin of the zone does not keep it (its data is not good: dbreg_store_image_lost()); unattached: the element is not in the attach table (round 3 EXTRA-2: a zone that a zone of
 * karidns.conf hid, shown again with no room in the table: it leaves memory and is attached from its record when a query asks) */
static uint64_t store_detach_x_locked(dbreg_view_t *rv, dbreg_zone_t *z, bool force, bool unattached) {
    const dbdir_ops_t *ops = dbdir();
    zone_db_entry_t *e = zdir_entry(z);
    if (!ops || !e || !store_zone_entry(e) || zone_xr(e)->catalog_member_count > 0 || zdir_hide_keeps(z) || (z->flags & ((force ? 0 : ZDIR_F_PIN) | ZDIR_F_DELETED | ZDIR_F_GARB | ZDIR_F_BUSY | ZDIR_F_NOTIFY_DEFER)) || (!force && (z->sig_hold & ZDIR_SIG_MEM)) ||
        atomic_load_explicit(&z->state, memory_order_relaxed) != ZDIR_ST_RESIDENT || e->evicted_bytes)
        return 0;
    if (unattached ? ops->attach_get(z->zid) == z : ops->attach_get(z->zid) != z) return 0;
    if (z->flags & ZDIR_F_QUEUED) {                            /* (round 3, H3-1: a bug, see store_elem_queued_locked(); the queue holds it: it stays in memory) */
        store_elem_queued_note(z, "detach");
        return 0;
    }
    if (nrn_pending_locked(rv->name, z->name)) return 0;       /* its NOTIFY is queued: the control thread looks the zone up in memory */
    if (atomic_load_explicit(&e->active_axfr, memory_order_acquire) > 0 || atomic_load_explicit(&e->is_transferring, memory_order_acquire)) return 0;
    if (atomic_load_explicit(&e->snapshot_refs, memory_order_acquire) != 1) return 0;     /* (a reader that holds the entry with a reference, or an object of the entry on the retire stack) */
    if (pthread_mutex_trylock(&e->writer_lock) != 0) return 0;
    if (atomic_load_explicit(&e->updated, memory_order_relaxed)) {        /* a dynamic UPDATE changed it: only the memory has the change (pinned until the database's version replaces it) */
        pthread_mutex_unlock(&e->writer_lock);
        return 0;
    }
    if (!notify_leaves_locked(rv, z, e, force && !unattached)) {
        pthread_mutex_unlock(&e->writer_lock);
        return 0;
    }
    e->evicted = true;                                 /* (writer_lock is held) an UPDATE that waited for the lock sees it and does not change this entry */
    ixfr_history_reset(e);
    uint64_t folded[ZCTR_N];
    fold_entry_locked(rv, z->name, e, true, folded);                                 /* (design 6.1: the counters go into the totals of the view and, with the most queries, into the table of the top zones) */
    atomic_fetch_add_explicit(&g_gone_queries, folded[ZCTR_QUERIES], memory_order_relaxed);
    zone_version_t *a = atomic_load_explicit(&e->rcu.active, memory_order_acquire);
    uint64_t bytes = (a && a->counted) ? a->bytes : 0;
    const uint64_t fixed = bytes ? atomic_load_explicit(&e->fixed_charged, memory_order_relaxed) : 0;
    bytes += fixed;
    const bool had_alias = (z->flags & ZDIR_F_ALIAS) != 0 || (a && a->image && (a->image->flags & ZONE_IMAGE_F_ALIAS));
    if (bytes) {
        a->counted = false;
        zone_bytes_resident_add(ZBYTES_DB, -(int64_t)bytes);       /* (the version and the entry's share; free_zone_db_entry() gives back what is in evicted_bytes) */
        zone_bytes_retired_add(ZBYTES_DB, (int64_t)bytes);
        e->evicted_bytes = bytes;
        atomic_fetch_add_explicit(&g_evict_inflight, (int64_t)bytes, memory_order_relaxed);
    } else {
        e->evicted_bytes = 0;
    }
    pthread_mutex_unlock(&e->writer_lock);
    ops->attach_remove(z);
    dbreg_unlink(rv, z);
    z->flags |= ZDIR_F_DELETED;
    if (z->rec_newer) zone_published_say(rv->name, z->name);      /* (from now on the zone is what its record says; an install that comes later finds that version there and no change) */
    atomic_fetch_add_explicit(&g_evictions, 1, memory_order_relaxed);
    logev_post(LOGC_DATABASE, 2, NULL, 0, "[DB] zone '%s' (view '%s') taken out of memory by memory-limit: %llu bytes, %llu queries since it came in", z->name, rv->name,
               (unsigned long long)bytes, (unsigned long long)zone_ctr_get(e, ZCTR_QUERIES));
    store_retire_counted_locked(e, z->name, folded, z, store_elem_free_cb);
    if (had_alias) alias_notify();
    void (*eh)(int) = atomic_load_explicit(&g_evict_hook, memory_order_acquire);
    if (eh) eh(t_evict_reason);
    return bytes ? bytes : 1;
}

/* 0.7 store S6: the image of the zone of this id is damaged and the record is KNOWN now (dns_server_internal.h).  The attach table finds the element by id; the registry finds its view. */
int dbreg_store_image_lost(uint32_t zid, bool (*backed)(const zone_version_t *v)) {
    const dbdir_ops_t *ops = dbdir();
    if (!ops || zid == ZREF_NOZID) return 0;
    int rc = 0;
    rcu_aux_read_lock();                                      /* (the version is looked at: see version_held_bytes(); the section is entered before the lock, as dbreg_pin_changed() does) */
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_zone_t *z = ops->attach_get(zid);
    zone_db_entry_t *e = z ? zdir_entry(z) : NULL;
    const zone_version_t *cv = e ? atomic_load_explicit(&e->rcu.active, memory_order_acquire) : NULL;
    const bool cv_backed = cv && backed(cv);                  /* (cv is not used after the section) */
    rcu_aux_read_unlock();                                   /* (before the detach: it retires the element, which must not happen inside a section) */
    if (z && cv_backed && !(z->flags & ZDIR_F_DELETED) && atomic_load_explicit(&z->state, memory_order_relaxed) == ZDIR_ST_RESIDENT) {
        dbreg_view_t *rv = NULL;
        for (size_t v = 0; v < g_dbreg_nviews && !rv; v++)
            if (ops->view_sid(g_dbreg_views[v].name) == (int)z->sview && dbreg_find(&g_dbreg_views[v], z->name, z->hash) == z) rv = &g_dbreg_views[v];
        dbdir_rec_t r;
        const int gr = rv ? rec_get_locked(ops, rv->name, z->name, &r) : 0;
        if (gr < 0) {
            rc = 1;                                           /* (a cell that is being written) */
        } else if (gr == 1 && r.zid == zid && r.state != 2 /* STORE_STATE_STORED */) {          /* (a record that is STORED again has a good image: the zone was read again and this is its new version) */
            char zname[ZREF_NAME_SIZE];                       /* (the detach can free z at once when no retire node can be made, store_retire_locked(): the log reads a copy; e is not read after a detach that returned non-zero) */
            snprintf(zname, sizeof zname, "%s", z->name);
            const uint64_t got = store_detach_x_locked(rv, z, true, false);
            if (got) syslog(LOG_WARNING, "[Store] (store.damaged) zone '%s' (view '%s'): its image in the store is damaged and the zone is served from it; it is taken out of memory and read from the database again", zname, rv->name);
            else rc = (atomic_load_explicit(&e->updated, memory_order_relaxed) ? 0 : 1);
        }
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return rc;
}

/* 0.7 store S3: the zone left the database: its record and (when it is in memory) its element go.  1: something was deleted; 0: nothing (no such zone, or another source id owns the name);
 * -1: the store could not delete the record: it stays, and so does the zone in memory (a zone that is served while its record survives comes back at the next start, and the caller must not
 * take the delete for done) */
static int dbreg_delete_store(const char *view, const char *name, int64_t source_id) {
    const dbdir_ops_t *ops = dbdir();
    bool had = false;
    uint32_t dzid = ZREF_NOZID;                                       /* the id the record had: it is reused, and the text of its last rejection must not show under the next zone that gets it */
    {
        dbdir_rec_t r0;
        if (ops->rec_get(view, name, &r0) && (source_id == 0 || r0.source_id == source_id || r0.source_id == 0)) dzid = r0.zid;
    }
    const int dr = ops->del(view, name, source_id, &had);
    if (dr < 0 && dr != -ENOENT) return -1;
    if (dr >= 0 && dzid != ZREF_NOZID && dbreg_notify_owed()) dbreg_notify_owed_done(dzid);      /* (the id goes to another zone) */
    bool removed = false;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    if (dzid != ZREF_NOZID) rec_told_drop_locked(dzid);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, name, zdir_name_hash(name)) : NULL;
    if (z && (z->kind & ZDIR_K_STORED) && (source_id == 0 || z->source_id == source_id || z->source_id == 0)) {
        zone_db_entry_t *e = zdir_entry(z);
        const bool had_alias = e && (entry_has_alias(e) || (z->flags & ZDIR_F_ALIAS));
        uint64_t folded[ZCTR_N] = { 0 };
        if (e) fold_entry_locked(rv, z->name, e, false, folded);
        fold_forget_locked(rv, z->name);
        ops->attach_remove(z);
        dbreg_unlink(rv, z);
        z->flags |= ZDIR_F_DELETED;
        if (store_elem_queued_locked(z, "delete")) {
        } else if (e) {
            store_retire_counted_locked(e, z->name, folded, z, store_elem_free_cb);
        } else {
            store_elem_free_cb(z);                        /* (never in the attach table: no reader has it) */
        }
        atomic_store_explicit(&g_glue_dirty, true, memory_order_release);      /* a zone that leaves publishes nothing: the zones whose glue came from it are told */
        if (had_alias) alias_notify();
        removed = true;
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    if (had || removed) dbreg_err_note_st(view, name, dzid, 0, NULL);        /* (both rings: the one in memory by name, the file's by id; no lock is held) */
    return (had || removed) ? 1 : 0;
}

/* ---- D1a step 7: transfers of zones that are out of memory (design 7, 12-6) ---- */
zone_db_entry_t *dbreg_xfr_acquire(zdir_elem_t *z) {
    zone_db_entry_t *e;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    e = zdir_entry(z);
    if (e) xfr_entry_hold(e);     /* (the registry's reference keeps it alive here; dbreg_evict_locked() reads active_axfr under this lock) */
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return e;
}

/* bg: a background fetch brought the zone (BGLOAD: the first to go under memory pressure, kept while there is room); else a transfer (EVICT_NEXT | XFRLOAD:
 * taken out when the transfer is over).  Both count in marked= of karictl dbstatus. */
static void mark_loaded_locked(dbreg_zone_t *z, bool bg) {
    zone_db_entry_t *e = z ? zdir_entry(z) : NULL;
    /* a zone that queries have been answered from since it came into memory (a query woke it up: the fetch was shared, or it arrived first) is no transfer-only read;
     * qseen is the entry's query counter when the manager last folded it into freq (0 for a new entry) */
    if (e && zone_queries32(e) != z->qseen) e = NULL;
    /* a pinned zone and one a dynamic UPDATE changed are never taken out; a zone that queries asked for more often than the zones the manager took out
     * last is worth its memory whoever loaded it; one that is marked already (admission) needs nothing */
    if (e && !(z->flags & (ZDIR_F_PIN | ZDIR_F_NOCACHE | ZDIR_F_EVICT_NEXT | ZDIR_F_BGLOAD | ZDIR_F_DELETED)) && !atomic_load_explicit(&e->updated, memory_order_relaxed) &&
        atomic_load_explicit(&z->freq, memory_order_relaxed) <= atomic_load_explicit(&g_victim_freq, memory_order_relaxed)) {
        if (bg) {
            z->flags |= ZDIR_F_BGLOAD;                 /* (no hint: without memory pressure the manager has nothing to do with it) */
        } else {
            z->flags |= ZDIR_F_EVICT_NEXT | ZDIR_F_XFRLOAD;
            cache_note_next(z);
        }
        atomic_fetch_add_explicit(&g_xfr_marked, 1, memory_order_relaxed);
    }
}

static void dbreg_mark_loaded(const char *view, const char *zone, bool bg) {
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    mark_loaded_locked(rv ? dbreg_find(rv, zone, zdir_name_hash(zone)) : NULL, bg);
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
}

void dbreg_xfr_loaded(const char *view, const char *zone) { dbreg_mark_loaded(view, zone, false); }
void dbreg_bg_loaded(const char *view, const char *zone) { dbreg_mark_loaded(view, zone, true); }

void dbreg_xfr_note(int kind) {
    if (kind >= 0 && kind < 4) atomic_fetch_add_explicit(&g_xfr_count[kind], 1, memory_order_relaxed);
}

/* ---- the cache manager's side (design 8.1 - 8.3): the limit, GDSF, admission ---- */

#define CACHE_MIN_RESIDENT_MS 100    /* a zone is not taken out before the queries it was loaded for have been answered (the worker looks at its wake-ups at every turn of its loop) */
#define CACHE_HARD_DIV 10            /* no zone is fetched while the database zones are above the limit plus 1/10 of it: the slack that fetches can use */
#define CACHE_AGE_MS 10000          /* the frequency counters are halved at most this often */
#define CACHE_HIGH_PCT 95            /* above this many percent of the limit the manager starts to take zones out ... */
#define CACHE_LOW_PCT 90             /* ... until it is at this many */
static int64_t g_cache_last_age_ms;
static _Atomic int64_t g_cache_last_warn_ms;


/* 0.7 (option B): the bytes the cache manager weighs against memory-limit for its evictions and for leaving zones out: what the database zones
 * serve, the previous versions and the retired versions, less the retired bytes that a reader or a transfer holds (zone_bytes_retired_held(): no
 * eviction can free them).  held can be a little above retired for a moment (two counters read apart): the difference is never negative. */
STATIC_TEST uint64_t dbreg_cache_used_bytes(const zone_bytes_t *zb, uint64_t held) {
    return zb->resident + zb->previous + (zb->retired > held ? zb->retired - held : 0);
}

/* 0.7 (option B): is a thread of the server in a read section for a second or more?  Then every version retired after it entered waits for it, and
 * no eviction frees that memory.  The cache manager's thread samples it: it advances the epoch (so that a reader that enters later observes a
 * newer one), and a second later asks whether a reader still holds the epoch it took (cache_reader_sample(), every round).  g_cache_long_reader is
 * read by the ingest too (dbreg_cache_over_high()); `karictl dbstatus` shows it (`long_reader=`). */
static _Atomic bool g_cache_long_reader;
static uint64_t g_cache_sample_epoch;      /* (the cache manager's thread only) */
static int64_t g_cache_sample_ms;
STATIC_TEST bool cache_reader_sample(int64_t now_ms) {
    if (g_cache_sample_ms == 0 || now_ms - g_cache_sample_ms >= 1000) {
        if (g_cache_sample_ms != 0) atomic_store_explicit(&g_cache_long_reader, !rcu_writer_is_safe(g_cache_sample_epoch), memory_order_relaxed);
        g_cache_sample_epoch = rcu_writer_advance_epoch();
        g_cache_sample_ms = now_ms;
    }
    return atomic_load_explicit(&g_cache_long_reader, memory_order_relaxed);
}
bool dbreg_cache_long_reader(void) { return atomic_load_explicit(&g_cache_long_reader, memory_order_relaxed); }
#ifdef KARIDNS_UNIT_TEST
void cache_reader_sample_reset_for_test(void) {
    g_cache_sample_ms = 0;
    g_cache_sample_epoch = 0;
    atomic_store_explicit(&g_cache_long_reader, false, memory_order_relaxed);
}
#endif

/* the retired bytes the cache manager does not count (option B): those a pass of the retire stack found held (zone_bytes_retired_held(): kept after
 * a short wait that did not end, or a transfer's pin), and, while a long reader is in its section, every retired version byte except what evictions
 * and dropped previous versions will free anyway (inflight: still counted, and subtracted from what is needed, as before) */
static uint64_t cache_excluded_retired(const zone_bytes_t *zb) {
    uint64_t ex = zone_bytes_retired_held(ZBYTES_DB);
    if (atomic_load_explicit(&g_cache_long_reader, memory_order_relaxed)) {
        const uint64_t inflight = dbreg_evict_inflight() + zone_prev_inflight();
        const uint64_t waiting = zb->retired > inflight ? zb->retired - inflight : 0;
        if (waiting > ex) ex = waiting;
    }
    return ex;
}

static void cache_peak_note(void) {
    zone_bytes_t zb;
    zone_bytes_get(ZBYTES_DB, &zb);
    uint64_t u = zb.resident + zb.retired + zb.previous;
    uint64_t p = atomic_load_explicit(&g_cache_peak, memory_order_relaxed);
    while (u > p && !atomic_compare_exchange_weak_explicit(&g_cache_peak, &p, u, memory_order_relaxed, memory_order_relaxed)) {}
}

/* The zone a fetch brought is about to wake the requests that wait for it (a query, an UPDATE): the time it may not be taken out of memory (CACHE_MIN_RESIDENT_MS)
 * starts now, not when the data was installed (the delta that shows the zone to the workers can come between the two), so that the woken request finds it. */
void dbreg_warm_freq(const char *view, const char *zone, uint32_t freq) {
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, zone, zdir_name_hash(zone)) : NULL;
    if (z && zdir_entry(z) && atomic_load_explicit(&z->freq, memory_order_relaxed) < freq) atomic_store_explicit(&z->freq, freq, memory_order_relaxed);
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
}

void dbreg_touch_loaded(const char *view, const char *zone) {
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, zone, zdir_name_hash(zone)) : NULL;
    if (z && zdir_entry(z)) z->t_load = (uint32_t)dns_mono_ms();
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
}

/* 0.7 (the zone store's tables in private memory): the bytes of the tables that the store's writers changed (store.tables.private_bytes) are memory the kernel cannot drop, and memory-limit
 * counts them: the zones get the limit less those bytes.  When the tables alone leave less than a tenth of the limit, the zones keep that tenth (the WARNING of the store glue says to raise
 * memory-limit): a limit that the tables fill must not stop every fetch. */
static _Atomic uint64_t g_cache_fixed;
void dbreg_cache_set_fixed(uint64_t bytes) { atomic_store_explicit(&g_cache_fixed, bytes, memory_order_relaxed); }
STATIC_TEST uint64_t cache_lim_eff(uint64_t lim) {
    const uint64_t fixed = atomic_load_explicit(&g_cache_fixed, memory_order_relaxed), floor = lim / 10;
    return lim - floor > fixed ? lim - fixed : floor;
}
/* The limit in force.  dbreg_cache_apply_limit() is the manager's: memory-limit of the configuration, every 50 ms (dns_db_ingest.c cache_thread) and at the start.  dbreg_cache_set_limit()
 * (the unit tests) sets one that the manager leaves until it is set to 0: before, the next write-back undid a test's limit at any moment (CI flakes rows 54, 65).  The hold is stored before
 * the limit and the write-back is a compare-exchange from the value it read before it looked at the hold, so a write-back that began before the hold cannot land after it. */
static _Atomic bool g_cache_limit_held;
void dbreg_cache_set_limit(uint64_t limit) {
  if (limit) atomic_store(&g_cache_limit_held, true);
  atomic_store(&g_cache_limit, limit);
  if (!limit) atomic_store(&g_cache_limit_held, false);
}
void dbreg_cache_apply_limit(uint64_t limit) {
  uint64_t cur = atomic_load(&g_cache_limit);
  if (atomic_load(&g_cache_limit_held) || cur == limit) return;
  (void)atomic_compare_exchange_strong(&g_cache_limit, &cur, limit);
}
uint64_t dbreg_cache_limit(void) { return atomic_load_explicit(&g_cache_limit, memory_order_relaxed); }
void dbreg_cache_note_miss(void) { atomic_fetch_add_explicit(&g_cache_misses, 1, memory_order_relaxed); }

/* is the memory of the database zones above the point where a zone that is loaded now should not be kept (limit set, used above the high mark)? */
bool dbreg_cache_over_high(uint64_t extra) {
    uint64_t lim = atomic_load_explicit(&g_cache_limit, memory_order_relaxed);
    if (!lim) return false;
    lim = cache_lim_eff(lim);
    zone_bytes_t zb;
    zone_bytes_get(ZBYTES_DB, &zb);
    return dbreg_cache_used_bytes(&zb, cache_excluded_retired(&zb)) + extra > lim / 100 * CACHE_HIGH_PCT;
}

/* The zones in memory are above the hard limit: no zone is fetched for a query meanwhile.  The retired bytes are not counted: they belong to versions that were
 * replaced or taken out and are freed within a second (the control tick, the end of a batch), and a fetch that was shed for them answered its query with "not
 * ready" although the memory in use was within the limit (two UPDATEs of big zones, one after the other). */
/* what the manager cannot take out of memory: the pinned, hidden and changed primaries (g_cache_pinned_bytes) and the secondaries and catalog consumers */
static uint64_t cache_pinned_total(void) { return atomic_load_explicit(&g_cache_pinned_bytes, memory_order_relaxed) + zone_bytes_db_sec(); }
/* the hard line (110% of the limit; with pinned zones that fill 90% of it or more, the pinned bytes plus 10%, and then 1/10 of that on top) */
static uint64_t cache_hard_line(uint64_t lim) {
    uint64_t pinned_now = cache_pinned_total();
    if (pinned_now > lim / 10 * 9) lim = pinned_now + lim / 10;     /* the pinned zones alone fill it: leave room for the others */
    return lim + lim / CACHE_HARD_DIV;
}
static _Atomic uint64_t g_cache_sig_n, g_cache_sig_bytes;    /* 0.7 signer-wait: the last whole cycle's count of the zones held in memory for the signer, and their bytes (cache_cycle_end_locked()) */
bool dbreg_cache_over_limit(void) {
    uint64_t lim = atomic_load_explicit(&g_cache_limit, memory_order_relaxed);
    if (!lim) return false;
    lim = cache_lim_eff(lim);
    zone_bytes_t zb;
    zone_bytes_get(ZBYTES_DB, &zb);
    /* 0.7 signer-wait: the versions held in memory for the signer (the last cycle's count) do not hold back the zone a query waits for: they are counted against the limit (the
     * other zones are taken out first, and the round warns), but availability comes first, so the memory may exceed the limit by what is held until the signer has signed it */
    const uint64_t sig = atomic_load_explicit(&g_cache_sig_bytes, memory_order_relaxed);
    return (zb.resident > sig ? zb.resident - sig : 0) > cache_hard_line(lim);
}

static _Atomic uint64_t g_room_evicted, g_room_relaxed;      /* zones taken out on demand (dbreg_cache_make_room()), of which younger than CACHE_MIN_RESIDENT_MS */
static _Atomic uint64_t g_sampled_evictions;     /* zones of the store that a sample of the attach table chose (cache_sample_evict_locked()) */
static _Atomic uint32_t g_reg_att_waiters;       /* 0.7 attach-align: threads that wait for the registry lock to register attaches (reg_lock_for_attach()) */
static _Atomic uint64_t g_evict_yields;          /* ... and the times a round of sampled detaches let the lock go for them (cache_evict_yield_locked()) */

void dbreg_cache_stats(dbreg_cache_stats_t *o) {
    zone_bytes_t zb;
    zone_bytes_get(ZBYTES_DB, &zb);
    o->limit = atomic_load_explicit(&g_cache_limit, memory_order_relaxed);
    o->fixed = atomic_load_explicit(&g_cache_fixed, memory_order_relaxed);
    o->resident = zb.resident;
    o->retired = zb.retired;
    o->previous = zb.previous;
    o->inflight = dbreg_evict_inflight();
    o->held = cache_excluded_retired(&zb);
    o->long_reader = dbreg_cache_long_reader();
    o->evictions = atomic_load_explicit(&g_evictions, memory_order_relaxed);
    o->rounds = atomic_load_explicit(&g_cache_rounds, memory_order_relaxed);
    o->cold = atomic_load_explicit(&g_cache_cold, memory_order_relaxed);
    o->marked = atomic_load_explicit(&g_cache_marked, memory_order_relaxed);
    o->xfr_marked = atomic_load_explicit(&g_xfr_marked, memory_order_relaxed);
    for (int i = 0; i < 4; i++) o->xfr[i] = atomic_load_explicit(&g_xfr_count[i], memory_order_relaxed);
    o->misses = atomic_load_explicit(&g_cache_misses, memory_order_relaxed);
    o->victim_freq = atomic_load_explicit(&g_victim_freq, memory_order_relaxed);
    o->pinned_bytes = cache_pinned_total();
    o->sec_bytes = zone_bytes_db_sec();
    o->peak = atomic_load_explicit(&g_cache_peak, memory_order_relaxed);
    o->room_evictions = atomic_load_explicit(&g_room_evicted, memory_order_relaxed);
    o->room_relaxed = atomic_load_explicit(&g_room_relaxed, memory_order_relaxed);
    o->sampled = atomic_load_explicit(&g_sampled_evictions, memory_order_relaxed);
    o->evict_yields = atomic_load_explicit(&g_evict_yields, memory_order_relaxed);
}

/* 0.8: what left memory is freed by the control thread's tick, once a second.  With queries for more zones than memory-limit holds the zones come and go thousands of times a second (attached from the store, used, taken
 * out), and a second of that was up to 90 MB at memory-limit 4m.  So the thread of the cache manager looks every 50 ms and frees when a quarter of the limit waits.  It never waits for a reader: the pass takes the
 * whole list and puts back what a reader may still see (zone_retire_process(false)).  When that is most of it, a long reader is in its section or a transfer holds its version, and the list would be made anew each time
 * for nothing: the next look is a second later.  Not in a read section, and not with the registry's lock held.  Without a limit nothing is done. */
#define RETIRE_EARLY_DIV 4
#define RETIRE_EARLY_REST_MS 1000
static _Atomic int64_t g_retire_rest_until;
#ifdef KARIDNS_UNIT_TEST
_Atomic uint64_t dbreg_test_retire_passes;
#endif
void dbreg_cache_retire_early(void) {
    const uint64_t lim = atomic_load_explicit(&g_cache_limit, memory_order_relaxed);
    if (!lim) return;
    zone_bytes_t zb;
    zone_bytes_get(ZBYTES_DB, &zb);
    const uint64_t held = zone_bytes_retired_held(ZBYTES_DB);       /* (known to be a reader's: they do not go now) */
    if (zb.retired <= held || zb.retired - held <= lim / RETIRE_EARLY_DIV) return;
    const int64_t now = dns_mono_ms();
    if (now < atomic_load_explicit(&g_retire_rest_until, memory_order_relaxed)) return;
#ifdef KARIDNS_UNIT_TEST
    atomic_fetch_add_explicit(&dbreg_test_retire_passes, 1, memory_order_relaxed);
#endif
    const uint64_t counts = zone_retire_process(false);
    if ((uint32_t)(counts >> 32) > (uint32_t)counts) atomic_store_explicit(&g_retire_rest_until, now + RETIRE_EARLY_REST_MS, memory_order_relaxed);
}

typedef struct {
    dbreg_view_t *rv;
    dbreg_zone_t *z;
    double prio;                  /* GDSF: the lowest goes first; negative: take out first */
    bool next;                    /* EVICT_NEXT / no-cache: taken out whatever is still to be freed (BGLOAD only goes first: prio < 0, next false) */
    uint64_t bytes;
    uint32_t freq;
    bool young;                   /* in memory for less than CACHE_MIN_RESIDENT_MS: it is not taken out yet */
    bool relax;                   /* young, but the queries it was read for are answered (room on demand may take it out, see dbreg_cache_make_room()) */
} cache_cand_t;

/* the priority of a candidate (the lowest goes first): zones marked evict-next or no-cache first, then those a background fetch brought, then GDSF */
static double cache_prio(uint16_t flags, uint32_t f, uint64_t bytes, bool *next) {
    *next = (flags & (ZDIR_F_EVICT_NEXT | ZDIR_F_NOCACHE)) != 0;
    return *next ? -2.0 : (flags & ZDIR_F_BGLOAD) ? -1.0 : ((double)f + 1.0) * (4096.0 + (double)bytes / 4.0) / (double)bytes;
}

static int cache_cand_cmp(const void *a, const void *b) {
    const cache_cand_t *x = a, *y = b;
    return x->prio < y->prio ? -1 : x->prio > y->prio ? 1 : 0;
}

/* One round of the cache manager (design 8.2).  Above CACHE_HIGH_PCT of the limit (resident and retired, not yet freed, bytes of the database zones)
 * it takes zones out of memory until the zones taken out so far would bring it to CACHE_LOW_PCT: the ones whose frequency per byte is lowest
 * (GDSF: priority = frequency * (read cost) / size, the cost being a fixed part plus a part per byte; the frequency counters are halved every
 * CACHE_AGE_MS, which is the ageing), the zones marked ZDIR_F_EVICT_NEXT first.  Pinned zones stay; so do zones that came into memory less than
 * CACHE_MIN_RESIDENT_MS ago.  Bytes of zones that were taken out but whose entries are not freed yet are in the retired total, and are
 * discounted from what is still to take out.  Returns how many zones were taken out. */
#ifdef KARIDNS_UNIT_TEST
static _Atomic bool g_cache_paused;                       /* a test freezes the manager to look at the state between two rounds */
void dbreg_cache_test_pause(bool on) { atomic_store_explicit(&g_cache_paused, on, memory_order_relaxed); }
bool dbreg_cache_manager_paused(void) { return atomic_load_explicit(&g_cache_paused, memory_order_relaxed); }
void dbreg_cache_test_set_victim_freq(uint32_t f) { atomic_store_explicit(&g_victim_freq, f, memory_order_relaxed); }
#endif
#ifndef KARIDNS_UNIT_TEST
bool dbreg_cache_manager_paused(void) { return false; }
#endif

/* The registry is looked at in slices: a round visits at most CACHE_SCAN_MAX elements (WALK_BUCKET()) from where the last one stopped (whole buckets, the views one
 * after the other), so the lock is held for a time that does not grow with the number of zones (a million zones: 50 rounds, 2.5 s, for a pass over all
 * of them).  The victims of a round are the lowest priorities of its slice.  A pass over everything (a "cycle") also gives the sums that need
 * every zone: the bytes of the pinned zones, whether a zone is marked evict-next, and the ageing (the counters are halved once for each zone, in the
 * cycle that starts after CACHE_AGE_MS). */
#define CACHE_SCAN_MAX 20000
static size_t g_scan_v, g_scan_b;                  /* where the next round starts */
static bool g_age_active;                          /* the counters are halved in this cycle */
static uint64_t g_cycle_pinned;                    /* the bytes of the pinned zones seen so far in this cycle */
static bool g_cycle_seen_next;                     /* a zone marked evict-next was seen in this cycle */
static uint64_t g_cycle_flags0;                    /* g_next_flags when the cycle started */
static cache_cand_t *s_cand;                       /* the candidates of a round (the manager thread's) */
static size_t s_cand_cap;

static void cache_freq_halve(dbreg_zone_t *z) {
    uint32_t f = atomic_load_explicit(&z->freq, memory_order_relaxed);
    while (!atomic_compare_exchange_weak_explicit(&z->freq, &f, f >> 1, memory_order_relaxed, memory_order_relaxed)) {}
}

/* 0.7 signer-wait: the zones held in memory for the signer (ZDIR_SIG_MEM) the walk saw in this cycle, and their bytes (in g_cycle_pinned too); the last whole cycle's, for dbstatus and the warning */
static uint64_t g_cycle_sig_n, g_cycle_sig_bytes;
static _Atomic int64_t g_cache_sig_warn_ms;                /* (the manager thread's) the last warning that the holds keep memory-limit exceeded */

void dbreg_signer_pinned(uint64_t *zones, uint64_t *bytes) {
    *zones = *bytes = 0;
    rcu_aux_read_lock();                                      /* (the versions of the entries are read for their bytes) */
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    for (size_t v = 0; v < g_dbreg_nviews; v++) {
        dbreg_view_t *rv = &g_dbreg_views[v];
        for (size_t b = 0; b < rv->nb; b++)
            for (dbreg_zone_t *z = rv->tab[b]; z; z = z->next) {
                const zone_db_entry_t *e = (z->sig_hold & ZDIR_SIG_MEM) ? zdir_entry(z) : NULL;
                if (!e) continue;
                const zone_version_t *a = atomic_load_explicit(&e->rcu.active, memory_order_acquire);
                (*zones)++;
                *bytes += (a && a->counted) ? a->bytes + atomic_load_explicit(&e->fixed_charged, memory_order_relaxed) : 0;
            }
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    rcu_aux_read_unlock();
}

static void cache_cycle_end_locked(void) {
    atomic_store_explicit(&g_cache_pinned_bytes, g_cycle_pinned, memory_order_relaxed);
    atomic_store_explicit(&g_cache_sig_n, g_cycle_sig_n, memory_order_relaxed);
    atomic_store_explicit(&g_cache_sig_bytes, g_cycle_sig_bytes, memory_order_relaxed);
    g_cycle_sig_n = g_cycle_sig_bytes = 0;
    /* the hint is dropped only if no zone was marked while the cycle ran (one marked after its bucket was passed has not been seen) */
    if (!g_cycle_seen_next && atomic_load_explicit(&g_next_flags, memory_order_relaxed) == g_cycle_flags0)
        atomic_store_explicit(&g_evict_next_hint, 0, memory_order_relaxed);
    g_cycle_pinned = 0;
    g_cycle_seen_next = false;
    g_age_active = false;
}

/* ---- 0.7 store S5 (design 4.4): eviction without a walk ----
 * With the store, the zones that are in memory are the attach table's (the registry holds their elements and nothing else that can be taken out), and the policy sees them through samples: 16 elements
 * picked at random from the table, the one with the lowest priority (GDSF as before: zones marked evict-next or no-cache first, then the background loads, then frequency per byte) is taken out, and
 * so on until what is needed is free.  A detach costs the sample and not the number of zones.  What the walk of the registry did for every element is done where it is needed:
 *   - the frequency: the queries since the last look are folded into it, and it is halved once for every CACHE_AGE_MS since then, when the element is sampled (z->qseen, z->t_age);
 *   - the bytes of the pinned zones: counted when the zone is registered (z->pin_charge, g_stored_pinned);
 *   - the marks for first eviction (no-cache, a transfer or a background fetch brought the zone): the element is put on a small ring when it is marked, and the round takes those out whatever is needed,
 *     when their minimum residency is over.  (A zone whose mark did not fit on the ring is found by the samples: its priority is the lowest.)
 * Primaries that are not the store's (the root zone; one that a disk which takes nothing has not even a record of) are few or none: they are found by a walk, made only when there is one that may go
 * (g_heap_loose) and when the samples did not free what is needed (cache_heap_evict_locked()).  The caller holds g_zone_db_rebuild_lock. */
#define CACHE_SAMPLE_N 16
#define CACHE_SAMPLE_ITER 2048        /* the most detaches (and samples) of one call: the lock is held for a bounded time */
static uint64_t g_sample_rng = 0x9E3779B97F4A7C15ull;
static uint64_t sample_rand(void) {
    uint64_t x = g_sample_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_sample_rng = x;
    return x * 0x2545F4914F6CDD1Dull;
}

/* the element's own look at itself: fold the queries and the ageing into its frequency and describe it as a candidate; false: it cannot be taken out now */
static bool sample_eval_locked(dbreg_zone_t *z, uint32_t now32, cache_cand_t *c) {
    zone_db_entry_t *e = zdir_entry(z);
    if (!e || e->source != ZONE_SRC_DB || e->evicted_bytes || !((z->kind & ZDIR_K_STORED) || z->loose) || (z->flags & ZDIR_F_DELETED)) return false;   /* (DELETED: replaced, it goes by itself: rv->sold) */
    const uint64_t bytes = version_held_bytes(e);
    if (bytes == 0) return false;
    uint32_t f = atomic_load_explicit(&z->freq, memory_order_relaxed);
    const uint32_t steps = (now32 - z->t_age) / CACHE_AGE_MS;
    if (steps) {                                                     /* the ageing: one halving for every CACHE_AGE_MS since the last look */
        f = steps >= 32 ? 0 : f >> steps;
        z->t_age += steps * CACHE_AGE_MS;
    }
    const uint32_t q32 = zone_queries32(e);
    const uint32_t dq = q32 - z->qseen;
    z->qseen = q32;
    f = f > UINT32_MAX - dq ? UINT32_MAX : f + dq;
    atomic_store_explicit(&z->freq, f, memory_order_relaxed);
    if (zdir_hide_keeps(z) || (z->flags & ZDIR_F_PIN) || (z->sig_hold & ZDIR_SIG_MEM) || atomic_load_explicit(&e->updated, memory_order_relaxed)) return false;
    if ((z->flags & (ZDIR_F_XFRLOAD | ZDIR_F_BGLOAD)) && dq > 0) z->flags &= (uint16_t)~(ZDIR_F_EVICT_NEXT | ZDIR_F_XFRLOAD | ZDIR_F_BGLOAD);
    dbreg_view_t *rv = dbreg_view_get(zone_vname(e), false);
    if (!rv) return false;
    const uint32_t age = now32 - z->t_load;
    c->rv = rv;
    c->z = z;
    c->bytes = bytes;
    c->freq = f;
    c->young = age < CACHE_MIN_RESIDENT_MS;
    c->relax = c->young && age >= 10 /* CACHE_ROOM_FLOOR_MS */ && zone_queries32(e) != 0;
    c->prio = cache_prio(z->flags, f, bytes, &c->next);
    return true;
}

/* 0.7 attach-align (A): the samples are taken in slices of CACHE_SAMPLE_SLICE, and between two slices the lock is let go for the attaches that wait for it (dbreg_attach_store_n():
 * at memory-limit 2G with 10 million zones every attach needs a zone taken out, and a round of the manager of up to CACHE_SAMPLE_ITER detaches held the lock 10-16 ms: 22 % of the attaches
 * waited that long to be registered, 2026-11-24 profile).  The callers keep nothing of the registry across the call but the counters they pass (the store's zones are sampled, not walked).
 * A thread that waits for the lock to register attaches says so (g_reg_att_waiters); the slice ends by letting it in, at most CACHE_YIELD_SPINS yields. */
#define CACHE_SAMPLE_SLICE 64
#define CACHE_YIELD_SPINS 256
static void reg_lock_for_attach(void) {
    if (pthread_mutex_trylock(&g_zone_db_rebuild_lock) == 0) return;
    atomic_fetch_add_explicit(&g_reg_att_waiters, 1, memory_order_relaxed);
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    atomic_fetch_sub_explicit(&g_reg_att_waiters, 1, memory_order_relaxed);
}
static void cache_evict_yield_locked(void) {
    if (atomic_load_explicit(&g_reg_att_waiters, memory_order_relaxed) == 0) return;
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    for (int i = 0; i < CACHE_YIELD_SPINS && atomic_load_explicit(&g_reg_att_waiters, memory_order_relaxed) != 0; i++) sched_yield();
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    atomic_fetch_add_explicit(&g_evict_yields, 1, memory_order_relaxed);
}

/* Take out zones by samples until `want` bytes are free (or nothing more can be taken).  allow_relaxed: room on demand, which may take a young zone whose queries are answered when the old ones do not
 * cover it.  Returns the bytes freed; *evicted and *nrelaxed count the zones, *boundary the highest frequency of an unmarked victim.  The lock is held at the call and at the return, and let go
 * between slices (above). */
static uint64_t cache_sample_evict_locked(uint64_t want, uint32_t now32, bool allow_relaxed, uint32_t *evicted, uint32_t *nrelaxed, uint32_t *boundary, bool *took_unflagged, int reason) {
    const dbdir_ops_t *ops = dbdir();
    uint64_t freed = 0;
    if (!ops || !ops->attach_sample) return 0;
    for (int pass = 0; pass < (allow_relaxed ? 2 : 1) && freed < want; pass++) {
        const bool relaxed = pass == 1;
        int dry = 0;
        for (unsigned iter = 0; iter < CACHE_SAMPLE_ITER && freed < want && dry < 4; iter++) {
            if (iter && iter % CACHE_SAMPLE_SLICE == 0) cache_evict_yield_locked();
            cache_cand_t best;
            bool have = false;
            for (int i = 0; i < CACHE_SAMPLE_N; i++) {
                dbreg_zone_t *z = ops->attach_sample(sample_rand());
                if (!z) break;
                cache_cand_t c;
                if (!sample_eval_locked(z, now32, &c)) continue;
                if (relaxed ? !(c.young && c.relax) : c.young) continue;
                if (!have || c.prio < best.prio) {
                    best = c;
                    have = true;
                }
            }
            if (!have) {
                dry++;
                continue;
            }
            t_evict_reason = reason;
            const uint64_t got = dbreg_evict_locked(best.rv, best.z);
            t_evict_reason = 0;
            if (!got) {
                dry++;
                continue;
            }
            dry = 0;
            freed += best.bytes;
            (*evicted)++;
            atomic_fetch_add_explicit(&g_sampled_evictions, 1, memory_order_relaxed);
            if (relaxed && nrelaxed) (*nrelaxed)++;
            if (!best.next) {
                *took_unflagged = true;
                if (best.freq > *boundary) *boundary = best.freq;
            }
        }
    }
    return freed;
}

/* The primaries that are in the heap directory while there is a store (g_heap_loose): what the samples of the attach table did not free is taken from them, the lowest priority first.  One slice of the registry a call, at most
 * CACHE_SCAN_MAX elements and CACHE_HEAP_N candidates, from where the last one stopped, as the walk without the store does.  The arguments are those of cache_sample_evict_locked(), which comes first: it lets the lock
 * go, so nothing that was found may be kept across it. */
#define CACHE_HEAP_N 512
static uint64_t cache_heap_evict_locked(uint64_t want, uint32_t now32, bool allow_relaxed, uint32_t *evicted, uint32_t *nrelaxed, uint32_t *boundary, bool *took_unflagged, int reason) {
    static cache_cand_t cand[CACHE_HEAP_N];                          /* (under the lock) */
    static size_t at_v, at_b;
    if (want == 0 || g_heap_loose == 0 || g_dbreg_nviews == 0) return 0;
    size_t n = 0, visited = 0, left = g_heap_loose;
    if (at_v >= g_dbreg_nviews) at_v = at_b = 0;
    if (at_b >= g_dbreg_views[at_v].nb) at_b = 0;
    const size_t v0 = at_v, b0 = at_b;
    do {
        dbreg_view_t *rv = &g_dbreg_views[at_v];
        if (at_b < rv->nb) {
            for (dbreg_zone_t *z = rv->tab[at_b]; z; z = z->next) {
                visited++;
                if (!z->loose) continue;
                left--;
                if (n < CACHE_HEAP_N && !zdir_hide_keeps(z) && sample_eval_locked(z, now32, &cand[n])) n++;
            }
            visited += WALK_BUCKET(at_b);
            at_b++;
        }
        if (at_b >= rv->nb) {
            at_b = 0;
            at_v = at_v + 1 < g_dbreg_nviews ? at_v + 1 : 0;
        }
    } while (left > 0 && n < CACHE_HEAP_N && visited < CACHE_SCAN_MAX && !(at_v == v0 && at_b == b0));
    if (n > 1) qsort(cand, n, sizeof(*cand), cache_cand_cmp);
    uint64_t freed = 0;
    for (int pass = 0; pass < (allow_relaxed ? 2 : 1); pass++)
        for (size_t i = 0; i < n && freed < want; i++) {
            const cache_cand_t *c = &cand[i];
            if (pass ? !(c->young && c->relax) : c->young) continue;
            t_evict_reason = reason;
            const uint64_t got = dbreg_evict_locked(c->rv, c->z);
            t_evict_reason = 0;
            if (!got) continue;
            freed += c->bytes;
            (*evicted)++;
            if (pass && nrelaxed) (*nrelaxed)++;
            if (!c->next) {
                *took_unflagged = true;
                if (c->freq > *boundary) *boundary = c->freq;
            }
        }
    return freed;
}

/* the zones marked for first eviction that fit the ring: taken out when their minimum residency is over, whatever is needed (the walk did the same for the elements it found marked) */
static void cache_enext_locked(uint32_t now32, uint32_t *evicted) {
    const dbdir_ops_t *ops = dbdir();
    size_t keep = 0;
    for (size_t i = 0; i < g_enext_n; i++) {
        const uint32_t zid = g_enext[i];
        dbreg_zone_t *z = ops ? ops->attach_get(zid) : NULL;
        if (!z || !(z->flags & (ZDIR_F_EVICT_NEXT | ZDIR_F_NOCACHE))) continue;       /* (gone, or no longer marked) */
        cache_cand_t c;
        if (!sample_eval_locked(z, now32, &c) || !(z->flags & (ZDIR_F_EVICT_NEXT | ZDIR_F_NOCACHE)) || c.young) {
            if (z->flags & (ZDIR_F_EVICT_NEXT | ZDIR_F_NOCACHE)) g_enext[keep++] = zid;        /* (not yet: young, or not evictable now) */
            continue;
        }
        t_evict_reason = DBREG_EVICT_LIMIT;
        if (dbreg_evict_locked(c.rv, z)) (*evicted)++;
        else g_enext[keep++] = zid;
        t_evict_reason = 0;
    }
    g_enext_n = keep;
    if (keep == 0) atomic_store_explicit(&g_evict_next_hint, 0, memory_order_relaxed);
}

uint32_t dbreg_cache_round(void) {
    uint64_t limit = atomic_load_explicit(&g_cache_limit, memory_order_relaxed);
    if (!limit) return 0;
    limit = cache_lim_eff(limit);
    zone_bytes_t zb;
    zone_bytes_get(ZBYTES_DB, &zb);
    (void)cache_reader_sample(burst_now_ms());
    uint64_t used = dbreg_cache_used_bytes(&zb, cache_excluded_retired(&zb));     /* (option B: not the retired bytes a reader holds) */
    cache_peak_note();
    uint64_t inflight = dbreg_evict_inflight() + zone_prev_inflight();     /* (previous versions dropped earlier that the retire stack has not freed are in the retired total) */
    bool pressure = used > limit / 100 * CACHE_HIGH_PCT;
    uint64_t need = 0;
    if (pressure) {
        uint64_t low = limit / 100 * CACHE_LOW_PCT;
        need = used > low ? used - low : 0;
        need = need > inflight ? need - inflight : 0;
        /* the versions kept for karictl rollback hold memory nobody reads: they go first, the oldest first, before any zone is taken out */
        if (need && zb.previous) {
            uint64_t pf = zone_prev_free_oldest(ZBYTES_DB, need);
            need = need > pf ? need - pf : 0;
        }
    }
    bool next_pending = atomic_load_explicit(&g_evict_next_hint, memory_order_relaxed) != 0;
    if (need == 0 && !next_pending) return 0;
    atomic_fetch_add_explicit(&g_cache_rounds, 1, memory_order_relaxed);

    int64_t now = dns_mono_ms();
    uint32_t now32 = (uint32_t)now;
    size_t nc = 0, visited = 0;
    uint32_t evicted = 0;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    if (g_dbreg_nviews == 0) {
        pthread_mutex_unlock(&g_zone_db_rebuild_lock);
        return 0;
    }
    if (g_scan_v >= g_dbreg_nviews) g_scan_v = g_scan_b = 0;
    if (g_scan_v == 0 && g_scan_b == 0) {                 /* a cycle starts: is the ageing due? */
        g_cycle_flags0 = atomic_load_explicit(&g_next_flags, memory_order_relaxed);
        if (now - g_cache_last_age_ms >= CACHE_AGE_MS) {
            g_age_active = true;
            g_cache_last_age_ms = now;
        }
    }
    const bool sampled = dbdir() != NULL && dbdir()->attach_sample != NULL;      /* 0.7 store S5: no walk of the registry; the zones of the store are taken out by samples (below) */
    size_t v = g_scan_v, b = g_scan_b;
    while (!sampled && visited < CACHE_SCAN_MAX) {
        if (v >= g_dbreg_nviews) {                        /* the end of the cycle: the next round starts again */
            cache_cycle_end_locked();
            v = b = 0;
            break;
        }
        dbreg_view_t *rv = &g_dbreg_views[v];
        if (b >= rv->nb) {
            v++;
            b = 0;
            continue;
        }
        const bool no_dir = dbreg_active_dir_locked(rv->name) == NULL;      /* (dbreg_evict_locked() takes nothing out of a view that no snapshot has) */
        for (dbreg_zone_t *z = rv->tab[b]; z; z = z->next) {
            visited++;
            if (g_age_active) cache_freq_halve(z);       /* (a zone out of memory ages as well: its misses are the frequency) */
            zone_db_entry_t *e = zdir_entry(z);
            if (!e || e->source != ZONE_SRC_DB || e->evicted_bytes) continue;
            uint64_t bytes = version_held_bytes(e);      /* (0.7 B1: what the zone holds, the entry included) */
            /* the frequency: the queries since the last time, plus the history (the misses of the time it was out of memory are in it) */
            uint32_t q32 = zone_queries32(e);
            uint32_t f = atomic_load_explicit(&z->freq, memory_order_relaxed);
            uint32_t dq = q32 - z->qseen;
            z->qseen = q32;
            f = f > UINT32_MAX - dq ? UINT32_MAX : f + dq;
            atomic_store_explicit(&z->freq, f, memory_order_relaxed);
            if (e->is_secondary) continue;                /* (in memory for good, and counted: zone_bytes_db_sec()) */
            if (zdir_hide_keeps(z) || no_dir || (z->flags & ZDIR_F_PIN) || (z->sig_hold & ZDIR_SIG_MEM) || atomic_load_explicit(&e->updated, memory_order_relaxed)) {        /* (signer-wait holds it, or a zone that a dynamic UPDATE changed is never taken out until the database replaces it: it is as good as pinned; so is one that a zone of karidns.conf or a catalog member hides, and one of a view that the configuration has no more) */
                g_cycle_pinned += bytes + ixfr_history_bytes(e);
                if (z->sig_hold & ZDIR_SIG_MEM) {
                    g_cycle_sig_n++;
                    g_cycle_sig_bytes += bytes;
                }
                continue;
            }
            if ((z->flags & (ZDIR_F_XFRLOAD | ZDIR_F_BGLOAD)) && dq > 0)   /* queries use the zone that a transfer or a background fetch brought: GDSF decides (design 7) */
                z->flags &= (uint16_t)~(ZDIR_F_EVICT_NEXT | ZDIR_F_XFRLOAD | ZDIR_F_BGLOAD);
            if (z->flags & ZDIR_F_EVICT_NEXT) g_cycle_seen_next = true;
            if (bytes == 0) continue;
            if (nc == s_cand_cap) {
                size_t ncap = s_cand_cap ? s_cand_cap * 2 : 1024;
                cache_cand_t *n = realloc(s_cand, ncap * sizeof(*n));
                if (!n) break;                           /* out of memory: take out what has been found */
                s_cand = n;
                s_cand_cap = ncap;
            }
            s_cand[nc].rv = rv;
            s_cand[nc].z = z;
            s_cand[nc].bytes = bytes;
            s_cand[nc].freq = f;
            s_cand[nc].young = now32 - z->t_load < CACHE_MIN_RESIDENT_MS;
            s_cand[nc].relax = false;
            s_cand[nc].prio = cache_prio(z->flags, f, bytes, &s_cand[nc].next);
            nc++;
        }
        visited += WALK_BUCKET(b);
        b++;
    }
    g_scan_v = v;
    g_scan_b = b;
    if (nc > 1) qsort(s_cand, nc, sizeof(*s_cand), cache_cand_cmp);
    uint64_t freed = 0;
    uint32_t boundary = 0;
    bool took_unflagged = false;
    uint64_t young_bytes = 0;              /* the bytes of the unflagged zones seen so far that are only too young to go (they would be taken out before the ones that follow) */
    if (sampled) {
        cache_enext_locked(now32, &evicted);
        if (need > freed) freed += cache_sample_evict_locked(need - freed, now32, false, &evicted, NULL, &boundary, &took_unflagged, DBREG_EVICT_LIMIT);
        if (need > freed) freed += cache_heap_evict_locked(need - freed, now32, false, &evicted, NULL, &boundary, &took_unflagged, DBREG_EVICT_LIMIT);
        atomic_store_explicit(&g_cache_pinned_bytes, g_stored_pinned, memory_order_relaxed);
    }
    for (size_t i = 0; i < nc; i++) {
        cache_cand_t *c = &s_cand[i];
        bool flagged = c->next;
        if (c->young) {
            if (!flagged) young_bytes += c->bytes;
            continue;
        }
        if (!flagged && freed >= need) break;
        /* a zone that is worth more is not taken out while cheaper ones that are only too young to go would cover what is still to be freed: the
         * round ends here and the next one, when they are old enough, decides (CACHE_MIN_RESIDENT_MS at most).  With few young zones, as under a
         * steady load, this never holds the round back. */
        if (!flagged && young_bytes >= need - freed) break;
        t_evict_reason = DBREG_EVICT_LIMIT;
        uint64_t got = dbreg_evict_locked(c->rv, c->z);
        t_evict_reason = 0;
        if (!got) continue;
        freed += c->bytes;
        evicted++;
        if (!flagged) {
            took_unflagged = true;
            if (c->freq > boundary) boundary = c->freq;
        }
    }
    if (took_unflagged) atomic_store_explicit(&g_victim_freq, boundary, memory_order_relaxed);
    const uint64_t sec_all = zone_bytes_db_sec(), pinned_all = atomic_load_explicit(&g_cache_pinned_bytes, memory_order_relaxed) + sec_all;
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    bool over_pinned = pinned_all >= limit && pressure;
    if (over_pinned && dns_said_once_per(&g_cache_last_warn_ms, now, 60000)) {
        syslog(LOG_WARNING, "[DB] (db.memory) the database zones that always stay in memory (%llu bytes: %llu of secondary and catalog zones, %llu of primary zones that are pinned, hidden, changed by an UPDATE, held for the signer or not stored yet) alone "
                            "exceed memory-limit (%llu); every other zone is taken out of memory again soon after a query has brought it in",
               (unsigned long long)pinned_all, (unsigned long long)sec_all, (unsigned long long)(pinned_all - sec_all), (unsigned long long)limit);
    }
    /* 0.7 signer-wait: the versions held for karidns-signer stay in memory whatever the limit (availability first: a zone is never served unsigned to make room) and are counted against it */
    const uint64_t sig_n = atomic_load_explicit(&g_cache_sig_n, memory_order_relaxed), sig_b = atomic_load_explicit(&g_cache_sig_bytes, memory_order_relaxed);
    if (sig_n && used > limit && dns_said_once_per(&g_cache_sig_warn_ms, now, 60000)) {
        syslog(LOG_WARNING, "[DB] (db.memory) signer-wait: the database zones (%llu bytes) are above memory-limit (%llu) and %llu zone(s) of karidns-signer (%llu bytes) are held in memory until the signer "
                            "has signed their newer version; they are not taken out (`karictl dbstatus` lists the zones that wait)",
               (unsigned long long)used, (unsigned long long)limit, (unsigned long long)sig_n, (unsigned long long)sig_b);
    }
    return evicted;
}

/* ---- 0.7 B2 W8: room on demand ----
 * A query for a zone that is out of memory is never refused for the zones in memory being above the hard line (110% of the limit): the request waits in the ingest thread, which calls dbreg_cache_make_room() to take zones out of memory now (the cache manager
 * does it every 50 ms, and not at all for zones younger than CACHE_MIN_RESIDENT_MS), and the fetch is made when there is room.  The rules that keep it from thrashing:
 *   - the same order as the manager: zones marked evict-next first, then the lowest frequency per byte (GDSF), so the coldest go first; pinned zones and zones that a dynamic
 *     UPDATE changed never; a zone with another state than RESIDENT (LOADING, ABSENT) is not in memory to take out (dbreg_evict_locked());
 *   - only as much as is needed: what the hard line is exceeded by plus room for the zones that wait (their number times the average size of the zones in memory), never
 *     below the manager's low mark (90%), so a burst of waiting requests cannot empty the cache;
 *   - the minimum residency is kept for every zone that is not needed: a zone younger than CACHE_MIN_RESIDENT_MS is taken only when the older ones do not cover what is needed
 *     (a second pass), and only when its queries have been answered (the entry has counted one, so nobody is still parked or woken for it: a parked query waits for a zone
 *     that is out of memory, and a woken one is answered within a turn of the worker's loop) and it has been in memory CACHE_ROOM_FLOOR_MS; a zone that has served nobody yet
 *     is never taken before its minimum residency is over.
 * The scan is read-only for the frequency counters (the manager folds them in), in slices of CACHE_SCAN_MAX from where the last call stopped, at most CACHE_ROOM_SLICES a call. */
#define CACHE_ROOM_FLOOR_MS 10
#define CACHE_ROOM_SLICES 4
static size_t g_room_v, g_room_b;                  /* where the next call starts (the ingest thread's) */
static cache_cand_t *s_room_cand;
static size_t s_room_cap;

/* one pass over the sorted candidates: the old ones, or (relaxed) the young ones that may go, until `want` is freed */
static void room_take_pass(const cache_cand_t *cand, size_t nc, bool relaxed, uint64_t want, uint64_t *freed, uint32_t *evicted, uint32_t *nrelaxed, uint32_t *boundary,
                           bool *took_unflagged) {
    for (size_t i = 0; i < nc && *freed < want; i++) {
        const cache_cand_t *c = &cand[i];
        if (relaxed ? !(c->young && c->relax) : c->young) continue;
        t_evict_reason = DBREG_EVICT_ROOM;
        const uint64_t room_got = dbreg_evict_locked(c->rv, c->z);
        t_evict_reason = 0;
        if (!room_got) continue;
        *freed += c->bytes;
        (*evicted)++;
        if (relaxed) (*nrelaxed)++;
        if (!c->next) {
            *took_unflagged = true;
            if (c->freq > *boundary) *boundary = c->freq;
        }
    }
}

/* 0.7 fix 8, hot.list: the zones in the attach table (at most `cap`), each as score << 32 | zone id, where the score is what the cache manager's frequency of the zone is now (aged to the time of this call,
 * with the queries the zone has answered since the manager folded them in), so that a sort puts the most used first.  The registry lock is held for the walk (a zone is seen once, as the sampler sees it);
 * no counter or flag of an element is changed.  Only the zones that have answered a query since they came into memory are collected (0.7 fix D): a restart that attached every zone the fill had made resident
 * (1.1 million random zones of 10 million at the first start) read them all again for a list that was meant to be the working set.  Returns how many were collected. */
size_t dbreg_hot_collect(uint64_t *out, size_t cap) {
    const dbdir_ops_t *ops = dbdir();
    if (!ops || !out) return 0;
    size_t n = 0, pos = 0;
    rcu_aux_read_lock();
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    const uint32_t now32 = (uint32_t)dns_mono_ms();
    for (zdir_elem_t *z; n < cap && (z = ops->attach_next(&pos)) != NULL;) {
        zone_db_entry_t *e = zdir_entry(z);
        if (!e || e->source != ZONE_SRC_DB || !(z->kind & ZDIR_K_STORED)) continue;
        if (zone_queries32(e) == 0) continue;                  /* 0.7 fix D: a zone that no query has been answered from since it came into memory is there because the fill, the list or a sibling brought it, not because it is asked for */
        uint32_t f = atomic_load_explicit(&z->freq, memory_order_relaxed);
        const uint32_t steps = (now32 - z->t_age) / CACHE_AGE_MS;
        f = steps >= 32 ? 0 : f >> steps;
        const uint32_t dq = zone_queries32(e) - z->qseen;
        f = f > UINT32_MAX - dq ? UINT32_MAX : f + dq;
        out[n++] = ((uint64_t)f << 32) | z->zid;
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    rcu_aux_read_unlock();
    return n;
}

#ifdef KARIDNS_UNIT_TEST
static _Atomic bool g_room_paused;                        /* a test makes the room on demand do nothing (the request has to wait) */
void dbreg_cache_test_room_pause(bool on) { atomic_store_explicit(&g_room_paused, on, memory_order_relaxed); }
#endif

uint32_t dbreg_cache_make_room(uint32_t nwant, uint32_t *relaxed_out) {
    uint32_t evicted = 0, nrelaxed = 0;
    if (relaxed_out) *relaxed_out = 0;
#ifdef KARIDNS_UNIT_TEST
    if (atomic_load_explicit(&g_room_paused, memory_order_relaxed)) return 0;
#endif
    const uint64_t limit0 = atomic_load_explicit(&g_cache_limit, memory_order_relaxed);
    if (!limit0) return 0;
    const uint64_t limit = cache_lim_eff(limit0);
    if (nwant == 0) nwant = 1;
    uint32_t boundary = 0;
    bool took_unflagged = false;
    size_t elems = 0;                                       /* (the slices without a store are as many as these fill: a table with few zones is gone through in more of them) */
    for (int slice = 0; slice < CACHE_ROOM_SLICES;) {
        int64_t now = dns_mono_ms();
        uint32_t now32 = (uint32_t)now;
        size_t nc = 0, visited = 0;
        uint64_t sumb = 0, nres = 0;
        bool wrapped = false;
        pthread_mutex_lock(&g_zone_db_rebuild_lock);
        if (g_dbreg_nviews == 0) {
            pthread_mutex_unlock(&g_zone_db_rebuild_lock);
            break;
        }
        if (g_room_v >= g_dbreg_nviews) g_room_v = g_room_b = 0;
        const bool sampled = dbdir() != NULL && dbdir()->attach_sample != NULL;      /* 0.7 store S5: the zones of the store are taken out by samples, not found by a walk */
        size_t v = g_room_v, b = g_room_b;
        while (!sampled && visited < CACHE_SCAN_MAX) {
            if (v >= g_dbreg_nviews) {                          /* the end of the registry: the next call starts again */
                v = b = 0;
                wrapped = true;
                break;
            }
            dbreg_view_t *rv = &g_dbreg_views[v];
            if (b >= rv->nb) {
                v++;
                b = 0;
                continue;
            }
            for (dbreg_zone_t *z = rv->tab[b]; z; z = z->next) {
                visited++;
                elems++;
                zone_db_entry_t *e = zdir_entry(z);
                if (!e || e->source != ZONE_SRC_DB || e->evicted_bytes) continue;
                uint64_t bytes = version_held_bytes(e);
                if (bytes == 0 || e->is_secondary || zdir_hide_keeps(z) || (z->flags & ZDIR_F_PIN) || (z->sig_hold & ZDIR_SIG_MEM) || atomic_load_explicit(&e->updated, memory_order_relaxed)) continue;
                sumb += bytes;
                nres++;
                if (nc == s_room_cap) {
                    size_t ncap = s_room_cap ? s_room_cap * 2 : 1024;
                    cache_cand_t *n = realloc(s_room_cand, ncap * sizeof(*n));
                    if (!n) continue;                           /* out of memory: take out what has been found */
                    s_room_cand = n;
                    s_room_cap = ncap;
                }
                /* the frequency the manager would have folded in by now (read-only: the manager's own pass does the folding and clears the marks) */
                uint32_t q32 = zone_queries32(e);
                uint32_t f = atomic_load_explicit(&z->freq, memory_order_relaxed);
                uint32_t dq = q32 - z->qseen;
                f = f > UINT32_MAX - dq ? UINT32_MAX : f + dq;
                uint16_t fl = z->flags;
                if ((fl & (ZDIR_F_XFRLOAD | ZDIR_F_BGLOAD)) && dq > 0) fl &= (uint16_t)~(ZDIR_F_EVICT_NEXT | ZDIR_F_XFRLOAD | ZDIR_F_BGLOAD);
                const uint32_t age = now32 - z->t_load;
                cache_cand_t *c = &s_room_cand[nc++];
                c->rv = rv;
                c->z = z;
                c->bytes = bytes;
                c->freq = f;
                c->young = age < CACHE_MIN_RESIDENT_MS;
                c->relax = c->young && age >= CACHE_ROOM_FLOOR_MS && zone_ctr_get(e, ZCTR_QUERIES) != 0;
                c->prio = cache_prio(fl, f, bytes, &c->next);
            }
            visited += WALK_BUCKET(b);
            b++;
        }
        g_room_v = v;
        g_room_b = b;
        zone_bytes_t zb;
        zone_bytes_get(ZBYTES_DB, &zb);
        if (sampled) {                                      /* (what the walk would have counted: the zones in memory and their mean size) */
            nres = dbdir()->attach_count() + g_heap_loose;
            const uint64_t secb = zone_bytes_db_sec();       /* (the secondaries are not in either number of zones) */
            sumb = zb.resident > secb ? zb.resident - secb : 0;
        }
        const uint64_t hard = cache_hard_line(limit), low = limit / 100 * CACHE_LOW_PCT;
        const uint64_t room_for = (nres ? sumb / nres : 0) * nwant;                       /* the zones that wait: their number times the average size of a zone in memory */
        uint64_t want = zb.resident + room_for > hard ? zb.resident + room_for - hard : 0;
        const uint64_t cap = zb.resident > low ? zb.resident - low : 0;
        if (want > cap) want = cap;                                                        /* (never below what the manager takes it to) */
        uint64_t freed = 0;
        if (want && sampled) {
            freed = cache_sample_evict_locked(want, now32, true, &evicted, &nrelaxed, &boundary, &took_unflagged, DBREG_EVICT_ROOM);
            if (freed < want) freed += cache_heap_evict_locked(want - freed, now32, true, &evicted, &nrelaxed, &boundary, &took_unflagged, DBREG_EVICT_ROOM);
        } else if (want && nc) {
            if (nc > 1) qsort(s_room_cand, nc, sizeof(*s_room_cand), cache_cand_cmp);
            room_take_pass(s_room_cand, nc, false, want, &freed, &evicted, &nrelaxed, &boundary, &took_unflagged);
            if (freed < want) room_take_pass(s_room_cand, nc, true, want, &freed, &evicted, &nrelaxed, &boundary, &took_unflagged);
        }
        pthread_mutex_unlock(&g_zone_db_rebuild_lock);
        if (freed >= want || wrapped) break;
        if (sampled || elems >= (size_t)(slice + 1) * CACHE_SCAN_MAX) slice++;
    }
    if (took_unflagged) atomic_store_explicit(&g_victim_freq, boundary, memory_order_relaxed);
    if (evicted) atomic_fetch_add_explicit(&g_room_evicted, evicted, memory_order_relaxed);
    if (nrelaxed) atomic_fetch_add_explicit(&g_room_relaxed, nrelaxed, memory_order_relaxed);
    if (relaxed_out) *relaxed_out = nrelaxed;
    return evicted;
}

/* ---- D1a step 7: the zones most asked for (design 8.4) ----
 * The same slices as the cache round (CACHE_SCAN_MAX elements under the lock, from where the last call stopped), so the lock is held for a time that does not
 * grow with the number of zones.  The frequency is the cache manager's (z->freq: the misses of a zone out of memory, the queries of a zone in memory folded in
 * from its observatory counter, here too, so that it is right when there is no memory pressure and the rounds do not scan); the counters are not halved here.
 * The candidates are copies (a zone may be deleted between two slices); the n_max with the highest frequency are kept in a heap. */
typedef struct { uint32_t freq; char *name; } hot_cand_t;      /* name: "view\0zone\0", a slot of the pool */
#define HOT_NAME_SLOT 160                                      /* bytes of a slot: view, zone and the two NULs.  The pool is allocated before the lock is taken: no malloc under it */
struct dbreg_hot {
    uint32_t n_max, n;
    hot_cand_t *heap;                                          /* a min-heap on freq */
    char *pool;                                                /* n_max slots; the heap's names point into them (a replaced candidate gives its slot to the new one) */
    uint32_t too_long;                                         /* zones left out because view + zone did not fit a slot */
    size_t v, b;                                               /* the cursor */
};

dbreg_hot_t *dbreg_hot_begin(uint32_t n_max) {
    if (n_max == 0) return NULL;
    dbreg_hot_t *h = calloc(1, sizeof(*h));
    if (!h) return NULL;
    h->heap = malloc((size_t)n_max * sizeof(*h->heap));
    h->pool = malloc((size_t)n_max * HOT_NAME_SLOT);
    if (!h->heap || !h->pool) {
        free(h->heap);
        free(h->pool);
        free(h);
        return NULL;
    }
    h->n_max = n_max;
    return h;
}

static void hot_sift_down(hot_cand_t *a, uint32_t n, uint32_t i) {
    for (;;) {
        uint32_t l = 2 * i + 1, r = l + 1, m = i;
        if (l < n && a[l].freq < a[m].freq) m = l;
        if (r < n && a[r].freq < a[m].freq) m = r;
        if (m == i) return;
        hot_cand_t t = a[i];
        a[i] = a[m];
        a[m] = t;
        i = m;
    }
}

static void hot_sift_up(hot_cand_t *a, uint32_t i) {
    while (i > 0) {
        uint32_t p = (i - 1) / 2;
        if (a[p].freq <= a[i].freq) return;
        hot_cand_t t = a[i];
        a[i] = a[p];
        a[p] = t;
        i = p;
    }
}

bool dbreg_hot_step(dbreg_hot_t *h) {
    bool done = false;
    size_t visited = 0;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    while (visited < CACHE_SCAN_MAX) {
        if (h->v >= g_dbreg_nviews) {
            done = true;
            break;
        }
        const dbreg_view_t *rv = &g_dbreg_views[h->v];
        if (h->b >= rv->nb) {
            h->v++;
            h->b = 0;
            continue;
        }
        for (dbreg_zone_t *z = rv->tab[h->b]; z; z = z->next) {
            visited++;
            if (z->shadowed || (z->flags & ZDIR_F_DELETED) || !dbreg_zone_known(z)) continue;
            uint32_t f = atomic_load_explicit(&z->freq, memory_order_relaxed);
            zone_db_entry_t *e = zdir_entry(z);
            if (e && e->source == ZONE_SRC_DB && !e->evicted_bytes) {         /* (as the cache round folds it) */
                uint32_t q32 = zone_queries32(e);
                uint32_t dq = q32 - z->qseen;
                z->qseen = q32;
                f = f > UINT32_MAX - dq ? UINT32_MAX : f + dq;
                atomic_store_explicit(&z->freq, f, memory_order_relaxed);
            }
            if (f == 0 || (h->n == h->n_max && f <= h->heap[0].freq)) continue;
            size_t vn = strlen(rv->name), zn = strlen(z->name);
            if (vn + 1 + zn + 1 > HOT_NAME_SLOT) {                             /* (a name this long is not a hot zone worth a larger pool) */
                h->too_long++;
                continue;
            }
            char *nm = h->n == h->n_max ? h->heap[0].name : h->pool + (size_t)h->n * HOT_NAME_SLOT;       /* (the slot of the candidate that leaves) */
            memcpy(nm, rv->name, vn + 1);
            memcpy(nm + vn + 1, z->name, zn + 1);
            if (h->n == h->n_max) {
                h->heap[0].freq = f;
                hot_sift_down(h->heap, h->n, 0);
            } else {
                h->heap[h->n].freq = f;
                h->heap[h->n].name = nm;
                hot_sift_up(h->heap, h->n);
                h->n++;
            }
        }
        visited += WALK_BUCKET(h->b);
        h->b++;
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return done;
}

STATIC_TEST int hot_cand_cmp(const void *a, const void *b) {    /* the highest frequency first; the name decides between equals, so that the list is the same when the counts are */
    const hot_cand_t *x = a, *y = b;
    if (x->freq != y->freq) return x->freq > y->freq ? -1 : 1;
    const int c = strcmp(x->name, y->name);                      /* (the name is "view\0zone\0": the view, then the zone) */
    return c ? c : strcmp(x->name + strlen(x->name) + 1, y->name + strlen(y->name) + 1);
}

uint32_t dbreg_hot_emit(dbreg_hot_t *h, void (*add)(void *ud, const char *view, const char *zone), void *ud) {
    uint32_t n = h->n;
    static bool s_long_logged;
    if (h->too_long && !s_long_logged) {
        s_long_logged = true;
        syslog(LOG_NOTICE, "[DB] hot list: %u zone(s) left out because the view and zone names together are longer than %d bytes (said once)", (unsigned)h->too_long, HOT_NAME_SLOT - 2);
    }
    qsort(h->heap, n, sizeof(*h->heap), hot_cand_cmp);
    for (uint32_t i = 0; i < n; i++) {
        const char *view = h->heap[i].name;
        add(ud, view, view + strlen(view) + 1);
    }
    dbreg_hot_free(h);
    return n;
}

void dbreg_hot_free(dbreg_hot_t *h) {
    if (!h) return;
    free(h->pool);
    free(h->heap);
    free(h);
}

uint64_t dbreg_evictions(void) { return atomic_load_explicit(&g_evictions, memory_order_relaxed); }
uint64_t dbreg_evict_inflight(void) {
    int64_t v = atomic_load_explicit(&g_evict_inflight, memory_order_relaxed);
    return v > 0 ? (uint64_t)v : 0;
}

#if defined(KARIDNS_TEST_EVICT) || defined(KARIDNS_UNIT_TEST)
/* TEST ONLY (not in a production build): evict one DB zone by name, as the cache manager does, whatever the memory limit says.  Deterministic tests
 * use it to put a zone out of memory (the state of an evicted zone: in the directory, no data); the data comes back through the fetch stream. */
uint16_t dbreg_test_flags(const char *view, const char *name) {
    uint16_t f = 0;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, name, zdir_name_hash(name)) : NULL;
    if (z) f = z->flags;
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return f;
}

/* TEST ONLY: the published index of the heap directory has the name (an element of the store must never be there: it is freed when the zone leaves memory) */
bool dbreg_test_in_heap_index(const char *view, const char *name) {
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    const bool in = zdir_lookup(dbreg_active_dir_locked(view), name) != NULL;
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return in;
}

/* TEST ONLY (round 3, H3-1): the element of the zone is put in the queue of the heap directory's index as a bug would put it (every way that queues refuses an element of the store) */
bool dbreg_test_queue_elem(const char *view, const char *name) {
    bool ok = false;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, name, zdir_name_hash(name)) : NULL;
    if (z && !(z->flags & ZDIR_F_QUEUED) && dbreg_queue_reserve(&rv->adds, rv->n_adds, &rv->cap_adds)) {
        rv->adds[rv->n_adds++] = z;
        z->flags |= ZDIR_F_QUEUED;
        atomic_fetch_add_explicit(&g_dbreg_pending, 1, memory_order_relaxed);
        ok = true;
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return ok;
}
uint64_t dbreg_test_queued_defers(void) { return atomic_load_explicit(&g_store_queued_defer, memory_order_relaxed); }

void dbreg_test_reg_waiter(int d) { atomic_fetch_add_explicit(&g_reg_att_waiters, (uint32_t)d, memory_order_relaxed); }
void dbreg_test_pin(const char *view, const char *name, bool pin) {
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, name, zdir_name_hash(name)) : NULL;
    zone_db_entry_t *e = z ? zdir_entry(z) : NULL;
    if (z && e) {
        if (pin) z->flags |= ZDIR_F_PIN;
        else z->flags &= (uint16_t)~ZDIR_F_PIN;
        pin_charge_set_locked(z, e);
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
}

/* what holds the entry of a zone in memory: its references (the registry's is one), and how many of them are versions or other objects on the retire stack, which wait for zone_retire_process() */
void dbreg_test_holds(const char *view, const char *name, int *refs, int *retired) {
    *refs = *retired = 0;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, name, zdir_name_hash(name)) : NULL;
    const zone_db_entry_t *e = z ? zdir_entry(z) : NULL;
    if (e) {
        *refs = (int)atomic_load_explicit(&e->snapshot_refs, memory_order_acquire);
        for (zone_retire_t *r = atomic_exchange_explicit(&g_zone_retire_head, NULL, memory_order_acquire), *nx; r; r = nx) {      /* (taken off, counted and put back: another thread may free the nodes of a stack that is only read) */
            nx = r->next;
            *retired += r->entry == e;
            zone_retire_push(r);
        }
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
}

/* NULL: the zone was taken out of memory.  Otherwise the reason, for karictl evict: "no such zone in memory" is a zone that is unknown or has no data in memory
 * already; the others say what holds it (dbreg_evict_locked() and store_detach_x_locked() return 0 for all of them and for the ones that are not listed: "busy"). */
const char *dbreg_test_evict_why(const char *view, const char *name) {
    const char *why = NULL;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, name, zdir_name_hash(name)) : NULL;
    zone_db_entry_t *e = z ? zdir_entry(z) : NULL;
    if (!z || !e || atomic_load_explicit(&z->state, memory_order_relaxed) != ZDIR_ST_RESIDENT) why = "no such zone in memory";
    else if (!dbreg_evict_locked(rv, z)) {
        if (atomic_load_explicit(&e->active_axfr, memory_order_acquire) > 0 || atomic_load_explicit(&e->is_transferring, memory_order_acquire)) why = "evict refused: a zone transfer holds the zone";
        else if ((z->flags & ZDIR_F_PIN) || (z->sig_hold & ZDIR_SIG_MEM) || atomic_load_explicit(&e->updated, memory_order_relaxed)) why = "evict refused: the zone is pinned (a dynamic UPDATE changed it, or the signer waits)";
        else if (nrn_pending_locked(rv->name, z->name)) why = "evict refused: a NOTIFY for the zone is queued";
        else if (atomic_load_explicit(&e->snapshot_refs, memory_order_acquire) != 1) why = "evict refused: a reader or another view still holds the zone";
        else why = "evict refused: the zone is busy (not a primary database zone, or its writer lock is held)";
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return why;
}
bool dbreg_test_evict(const char *view, const char *name) { return dbreg_test_evict_why(view, name) == NULL; }
#endif

int dbreg_delete(const char *view, const char *name, int64_t source_id) {
    int rc = 0;
    {
        const xfr_store_ops_t *const xo = atomic_load_explicit(&g_xfr_ops, memory_order_acquire);
        if (xo && xo->db_leave) xo->db_leave(view, name, source_id);      /* 0.8: the copy of a secondary, before the record: the same id can be another zone's at once (SQLite3) */
    }
    if (dbdir()) {                                                            /* 0.7 S3: a zone of the store (a zone of the heap directory is looked for below) */
        const int sr = dbreg_delete_store(view, name, source_id);
        if (sr < 0) return sr;
        /* 0.7 P3: a record that was deleted may have been the reconcile's memory of a secondary or catalog consumer (STORE_F_NONSTORE), whose zone is an element of the heap directory:
         * that goes too (below).  Returning here left the zone served after its row was deleted, and its copy in the store for ever */
        if (sr > 0) rc = 1;
    }
    bool gone_sec = false;                                                   /* (0.7 P3: a database secondary leaves: the GC of its copy, after the lock) */
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, name, zdir_name_hash(name)) : NULL;
    if (z && (source_id == 0 || z->source_id == source_id)) {      /* (0.7 WP7b: source id 0 is a delete by name: the loader found no such zone in the database) */
        gone_sec = dbreg_entry_is_db_secondary(zdir_entry(z));
        /* An element that is in the index, or waits in the queue of additions, leaves the index with the next delta; any other
         * one only older snapshots can have (a rebuild hid it): it goes to the garbage at once.  Never freed here: the readers of
         * an older snapshot can have found it in the shared directory. */
        zdir_t *d = dbreg_active_dir_locked(view);
        bool defer = (z->flags & ZDIR_F_QUEUED) || zdir_lookup(d, z->name) == z;
        if (defer && !dbreg_queue_reserve(&rv->removes, rv->n_removes, &rv->cap_removes)) {
            rc = -1;
        } else {
            dbreg_unlink(rv, z);
            z->flags |= ZDIR_F_DELETED;
            if (defer) {
                rv->removes[rv->n_removes++] = z;
                atomic_fetch_add_explicit(&g_dbreg_pending, 1, memory_order_relaxed);
            } else {
                garb_elem(&g_garb, z);
            }
            rc = 1;
        }
    }
    if (rv && rc == 1) sold_drop_name_locked(rv, name);              /* (round 3 review, Low 1: the old element of the store that waited for the delta, or for the queries from before it, goes with its zone) */
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    if (rc == 1 && gone_sec) dbreg_db_secondary_gone();
    if (rc == 1 && atomic_load(&g_catalog_skipped) != 0) atomic_store_explicit(&g_catalog_recheck, true, memory_order_release);      /* D17-1: a catalog may list the name: its member is made now (catalog_recheck_tick()) */
    if (rc == 1) replica_name_free();
    return rc;
}

bool dbreg_is_refused(const char *view, const char *name) {
    if (dbreg_refused_count() == 0) return false;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    const dbreg_view_t *const rv = dbreg_view_get(view, false);
    const bool r = rv && refused_has(rv, name);
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return r;
}

void dbreg_refused_offer(void) {
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    g_refused_offer++;
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
}

void dbreg_refused_gone(const char *view) {
    size_t at = 0;
    while (dbreg_refused_count() != 0) {
        char name[256];
        int64_t id = 0;
        bool found = false;
        pthread_mutex_lock(&g_zone_db_rebuild_lock);
        dbreg_view_t *const rv = dbreg_view_get(view, false);
        zdir_tab_t *const t = rv && rv->refd ? atomic_load_explicit(&rv->refd->tab, memory_order_relaxed) : NULL;
        for (; t && at < t->cap && !found; at++) {
            const zdir_elem_t *const e = atomic_load_explicit(&t->slot[at], memory_order_relaxed);
            if (!e || e == ZDIR_TOMB || e->t_load == g_refused_offer) continue;
            const dbreg_zone_t *const z = dbreg_find(rv, e->name, e->hash);
            if (!z || refused_over(z)) continue;
            snprintf(name, sizeof(name), "%s", z->name);
            id = z->source_id;
            found = true;
        }
        pthread_mutex_unlock(&g_zone_db_rebuild_lock);
        if (!found) return;
        if (dbreg_delete(view, name, id) > 0) syslog(LOG_INFO, "[DB] zone '%s' (view '%s'), which was refused, is not in the database any more", name, view);
    }
}

size_t dbreg_pending_count(void) {
    return atomic_load_explicit(&g_dbreg_pending, memory_order_relaxed) + (atomic_load_explicit(&g_garb_force, memory_order_acquire) ? 1u : 0u);
}

/* the queues of a view are done with (applied to the index, or no longer needed because a rebuild read the registry): the deleted
 * elements and the replaced entries go to the garbage, the waiting ones are not waiting any more; the lock is held */
static void dbreg_pending_drop_view_locked(dbreg_view_t *rv) {
    for (size_t i = 0; i < rv->n_adds; i++) {
        zdir_elem_t *a = rv->adds[i];
        a->flags &= (uint16_t)~ZDIR_F_QUEUED;
        if ((a->kind & ZDIR_K_STORED) && (a->flags & ZDIR_F_DELETED)) {      /* (round 3, H3-1: an element of the store that a drop left to the queue, store_elem_queued_locked()) */
            zone_db_entry_t *e = zdir_entry(a);
            if (e) store_retire_locked(e, a, store_elem_free_cb);
            else store_elem_free_cb(a);
        }
    }
    for (size_t i = 0; i < rv->n_removes; i++) garb_elem(&g_garb, rv->removes[i]);
    for (zdir_gent_t *n = rv->repl, *nx; n; n = nx) {
        nx = n->next;
        n->next = g_garb.ents;
        g_garb.ents = n;
    }
    atomic_fetch_sub_explicit(&g_dbreg_pending, rv->n_adds + rv->n_removes + rv->n_repl + (rv->tick_full ? 1u : 0u), memory_order_relaxed);
    rv->n_adds = rv->n_removes = rv->n_repl = 0;
    rv->tick_full = false;
    rv->repl = NULL;
    /* the queues of a start (a million additions) are not kept: the directory costs memory per zone, not per zone that ever waited */
    if (rv->cap_adds > DBREG_QUEUE_KEEP) {
        free(rv->adds);
        rv->adds = NULL;
        rv->cap_adds = 0;
    }
    if (rv->cap_removes > DBREG_QUEUE_KEEP) {
        free(rv->removes);
        rv->removes = NULL;
        rv->cap_removes = 0;
    }
}

static void dbreg_pending_drop_locked(void) {
    for (size_t v = 0; v < g_dbreg_nviews; v++) dbreg_pending_drop_view_locked(&g_dbreg_views[v]);
}

/* the queues of the views the configuration no longer has (a reused snapshot keeps the queues of its views); the lock is held */
static void dbreg_pending_drop_gone_locked(const server_config_t *cfg) {
    for (size_t v = 0; v < g_dbreg_nviews; v++) {
        dbreg_view_t *rv = &g_dbreg_views[v];
        bool have = false;
        for (const view_config_t *vc = cfg->views; vc && !have; vc = vc->next) have = vc->name && strcasecmp(vc->name, rv->name) == 0;
        if (!have) {
            dbreg_pending_drop_view_locked(rv);
            sold_drain_view_locked(rv);
        }
    }
}

/* (round 3, EXTRA-2) A zone of the store that is in memory and that a zone of karidns.conf or a catalog member hid (dbreg_commit_store() took it out of the attach table, the way the queries find a
 * zone of the store) is shown again: it goes back into the attach table.  Before, it stayed out of it: in memory, found by no query (every query parked for an attach that the registry answered
 * "resident"), never taken out of memory.  No room in the table: it leaves memory (its record stays: the next query attaches it); not now either (an UPDATE, a transfer): it stays hidden until its
 * next version or the next reconfiguration, said in the log.  The lock is held. */
static void store_unhide_locked(dbreg_view_t *rv, dbreg_zone_t *z) {
    const dbdir_ops_t *ops = dbdir();
    if (!ops || ops->attach_get(z->zid) == z) return;
    if (ops->attach_reserve(1) && ops->attach_put(z)) return;
    char nm[DNS_NAME_TEXT_SIZE];                                 /* (round 3 review, B1: the detach can free z at once when no retire node can be made, so the log reads a copy) */
    snprintf(nm, sizeof nm, "%s", z->name);
    if (store_detach_x_locked(rv, z, true, true)) {
        syslog(LOG_WARNING, "[Store] zone '%s' (view '%s') is shown again, but the table of attached zones has no room: it was taken out of memory and is attached from the store when a query asks",
               nm, rv->name);
        return;
    }
    z->shadowed = true;
    pin_charge_set_locked(z, zdir_entry(z));
    syslog(LOG_ERR, "[Store] zone '%s' (view '%s') is shown again, but the table of attached zones has no room and the zone cannot leave memory now: it stays hidden until its next version or "
           "the next reconfiguration", z->name, rv->name);
}

static bool g_secondary_shown;                 /* a rebuild shows a secondary of the database again: when it is published the catalogs are processed again (under the lock) */
/* The registry's elements of one view that the new configuration does not hide (beta design 4.5); the lock is held.
 * vc: the view of the new configuration; one that takes no zones of the database ("database none;") hides them all.  *out: a malloc'ed array of the elements.  Updates the
 * shadowed flags and logs the changes.  (size_t)-1: out of memory. */
static size_t dbreg_collect_view_locked(const view_config_t *vc, zdir_elem_t ***out) {
    *out = NULL;
    dbreg_view_t *rv = vc->name ? dbreg_view_get(vc->name, false) : NULL;
    if (!rv || rv->count == 0) return 0;
    zdir_elem_t **list = malloc(rv->count * sizeof(*list));
    if (!list) return (size_t)-1;
    size_t n = 0;
    burst_yield_t by = BURST_YIELD_INIT;
    for (size_t b = 0; b < rv->nb; b++) {
        for (dbreg_zone_t *z = rv->tab[b], *next; z; z = next) {
            next = z->next;                                              /* (round 3 review, L2: store_unhide_locked() below can retire z, and free it at once when no retire node can be made) */
            if (!dbreg_zone_known(z)) continue;
            burst_yield(&by);
            const bool none = vc->database_none;                        /* (said once for the view: the rebuild) */
            const bool sh = none || view_cfg_has(vc, z->name);          /* (D17-1: a catalog member does not hide it: the rebuild does not keep that member) */
            const bool by_view = none || (z->shadowed && z->shadow_by == DBREG_SH_VIEW);
            if (sh && !z->shadowed && !by_view)
                syslog(LOG_WARNING, "[DB] zone %s from the DB is shadowed by the zone in karidns.conf (view '%s')", z->name, vc->name);
            else if (!sh && z->shadowed && !by_view)
                syslog(LOG_NOTICE, "[DB] zone %s (view '%s') is served from the DB again: the %s is gone", z->name, vc->name, dbreg_sh_text(z->shadow_by) + 2);
            const bool unhide = !sh && z->shadowed, turned = sh != z->shadowed;
            const uint8_t by = none ? DBREG_SH_VIEW : sh ? DBREG_SH_CONFIG : DBREG_SH_NONE, by_before = z->shadow_by;
            z->shadowed = sh;
            z->shadow_by = by;
            if (turned || by != by_before) pin_charge_set_locked(z, zdir_entry(z));
            if (!sh && turned && (by_before == DBREG_SH_VIEW || by_before == DBREG_SH_CONFIG) && zdir_entry(z) && zdir_entry(z)->is_secondary) {
                zone_x_t *const zx = zone_x(zdir_entry(z));             /* (a catalog consumer is back without its members, which the tick makes: until its next refresh the GC keeps their copies, as after a start) */
                g_secondary_shown = true;
                if (zx) {
                    atomic_store_explicit(&zx->xfr_refreshed, false, memory_order_release);
                    atomic_store_explicit(&zx->xfr_first_pass, false, memory_order_release);      /* (... and that refresh asks for the pass that deletes those of the members it does not list) */
                }
            }
            if (unhide && (z->kind & ZDIR_K_STORED) && zdir_entry(z)) {
                store_unhide_locked(rv, z);                              /* (B1: z may be freed now; a zone of the store never enters the list) */
                continue;
            }
            if (!sh && !(z->kind & ZDIR_K_STORED)) list[n++] = z;       /* (0.7 S3: a zone of the store is not in the directory's index: the lookup asks the store) */
        }
    }
    *out = list;
    return n;
}

/* The match-clients of a view snapshot from a list of names (the view's configuration, or the view of the snapshot being
 * replaced): copies of the names and the parsed ACL.  aml: the list as written; only one with a `key` element, or that the flat list cannot say (aml_t.flat_inexact), is kept (a reference,
 * select_view_req() evaluates it with the TSIG key of the request; the names are empty for it).  false: out of memory (what was allocated
 * stays for free_zone_db_snapshot() to release).  dst: the match-destinations as written; a list that starts with `any` restricts nothing and is not
 * kept, so that such a view costs what a view without the statement does.  snap: the snapshot the view is of. */
static bool view_set_match_lists(zone_db_snapshot_t *snap, view_snapshot_t *vs, char *const *names, int count, aml_t *aml, aml_t *dst) {
    if (dst && !(dst->count > 0 && dst->elems[0].kind == AML_E_ANY && !dst->elems[0].neg)) {
        if (!snap->match_dst) snap->match_dst = calloc(snap->view_count, sizeof(aml_t *));
        if (!snap->match_dst) return false;
        snap->match_dst[vs - snap->views] = aml_ref(dst);
    }
    vs->match_clients_count = count;
    vs->match_clients = NULL;
    vs->match_clients_parsed = NULL;
    /* (count 0: there are no names, and without the list as well the view would be one that has no match-clients, which is for everybody) */
    vs->match_aml = (aml && (count <= 0 || aml->has_key || aml->flat_inexact || aml->flat_narrower)) ? aml_ref(aml) : NULL;
    if (count <= 0) return true;
    vs->match_clients = calloc(count, sizeof(char *));
    if (!vs->match_clients) return false;
    for (int i = 0; i < count; i++) {
        if (names[i] && !(vs->match_clients[i] = strdup(names[i]))) return false;
    }
    vs->match_clients_parsed = acl_list_parse(vs->match_clients, vs->match_clients_count);
    return true;
}

/* A snapshot that has the views and settings of `old` and shares its directories (what a delta, or a catalog change, publishes after
 * it changed them in place).  NULL: out of memory. */
static zone_db_snapshot_t *snap_clone_locked(const zone_db_snapshot_t *old) {
    zone_db_snapshot_t *ns = calloc(1, sizeof(*ns));
    if (!ns) return NULL;
    if (old->view_count) ns->views = calloc(old->view_count, sizeof(view_snapshot_t));
    if (old->view_count && !ns->views) {
        free(ns);
        return NULL;
    }
    ns->view_count = old->view_count;
    ns->ixfr_history = old->ixfr_history;
    ns->built_cfg = old->built_cfg;
    ns->built_gen = old->built_gen;
    ns->cfg = old->cfg;
    atomic_init(&ns->reader_count, 0);
    bool ok = true;
    for (size_t v = 0; v < old->view_count; v++) {
        const view_snapshot_t *ov = &old->views[v];
        view_snapshot_t *vs = &ns->views[v];
        vs->name = strdup(ov->name ? ov->name : "");
        vs->db_none = ov->db_none;
        vs->rrl_scope = ov->rrl_scope;
        ok = ok && vs->name != NULL && view_set_match_lists(ns, vs, ov->match_clients, ov->match_clients_count, ov->match_aml, old->match_dst ? old->match_dst[v] : NULL);
        if (ov->dir) {
            zdir_ref(ov->dir);
            vs->dir = ov->dir;
        }
        refused_link_locked(vs);
        if (ok && ov->ivdb_n) {            /* the names shared from the database of another view (D1a phase 2): the owner views are the new snapshot's */
            ok = view_ivdb_alloc(vs, ov->ivdb_n);
            for (size_t i = 0; ok && i < ov->ivdb_cap; i++) {
                const zdir_ivdb_t *l = &ov->ivdb[i];
                if (l->name) ok = view_ivdb_add(vs, l->name, &ns->views[l->src - old->views]);
            }
        }
    }
    if (!ok) {
        free_zone_db_snapshot(ns);
        return NULL;
    }
    return ns;
}

/* ---- the change of one directory, planned before anything is changed, so that an out-of-memory leaves it as it was ---- */
typedef struct {
    zdir_t *dir;
    zdir_elem_t **rem;                 /* to take out of the index (sorted by address once the plan is made) */
    size_t nrem, caprem;
    zdir_elem_t **add;                  /* to put in; an element of the same name is replaced */
    size_t nadd, capadd;
    zdir_elem_t **unhide;               /* the registry elements among `add` that come back (their hidden state ends with the change) */
    size_t nunhide, capunhide;
    size_t nst_unhide;                  /* (round 3) of them, the elements of the store: not in `add` (never in the index), back in the attach table (store_unhide_locked()) */
    size_t repl_changes;                /* the replaced entries that were served: each counts as a removal and an addition */
    zdir_tick_t *tick;                  /* the new tick list */
    bool tick_set;
    bool full_tick;                     /* build the tick list from the index, not from the old list (an entry was replaced) */
    /* what is put in force with the change and not before (a plan that fails changes nothing) */
    zone_db_entry_t **gone;             /* the entries of catalog consumers that leave: their CoO intentions are dropped */
    size_t ngone;
    struct dplan_hide { zdir_elem_t *z; uint8_t by; } *hide;   /* registry elements that an element already in the index hides (D17-1, D-PRIO) */
    size_t nhide, caphide;
    const char *vname;                  /* the view (for the log) */
    bool member_left;                   /* a catalog member leaves the index: the GC of its stored copy is asked for */
    bool catalog_left;                  /* ... a catalog consumer of the database: the same for its members, when the snapshot without it is published */
    char **left;                        /* ... their names (xfr_store_ops_t.leave_begin()) */
    size_t nleft, capleft;
    bool alias_touch;                   /* set by dplan_apply(): an element that carries ALIAS records goes in or out of the index (0.7 B2) */
} dplan_t;

static void names_free(char **v, size_t n) {
    for (size_t i = 0; i < n; i++) free(v[i]);
    free(v);
}
static bool names_add(char ***v, size_t *n, size_t *cap, const char *name) {
    if (*n == *cap) {
        const size_t nc = *cap ? *cap * 2 : 64;
        char **const t = realloc(*v, nc * sizeof(*t));
        if (!t) return false;
        *v = t;
        *cap = nc;
    }
    if (!((*v)[*n] = strdup(name))) return false;
    (*n)++;
    return true;
}
static void dplan_free(dplan_t *p) {
    free(p->rem);
    free(p->add);
    free(p->unhide);
    free(p->tick);
    free(p->gone);
    free(p->hide);
    names_free(p->left, p->nleft);
}

/* ZDIR_K_OWNED elements that leave the index are garbage; so are the deleted registry ones.  The hidden ones are still the registry's. */
static void dplan_apply(dplan_t *p) {
    zdir_t *d = p->dir;
    /* B7b: a catalog consumer that leaves takes its CoO intentions with it */
    for (size_t i = 0; i < p->ngone; i++) {
        int q = 0;
        while (q < g_pending_coo_count) {
            if (strcasecmp(g_pending_coo[q].old_catalog, p->gone[i]->domain) == 0) {
                g_pending_coo[q] = g_pending_coo[g_pending_coo_count - 1];
                g_pending_coo_count--;
            } else {
                q++;
            }
        }
    }
    for (size_t i = 0; i < p->nhide; i++) {
        p->hide[i].z->shadowed = true;                    /* (a zone of karidns.conf that is there wins too: D-PRIO) */
        p->hide[i].z->shadow_by = p->hide[i].by;
        pin_charge_set_locked(p->hide[i].z, zdir_entry(p->hide[i].z));
        syslog(LOG_WARNING, "[DB] zone %s from the DB is hidden by %s of the same name (view '%s')", p->hide[i].z->name, dbreg_sh_text(p->hide[i].by), p->vname ? p->vname : "");
        if (p->hide[i].by == DBREG_SH_REPLICA) atomic_store_explicit(&g_replica_recheck, true, memory_order_release);
    }
    for (size_t i = 0; i < p->nunhide; i++) {
        p->unhide[i]->shadowed = false;
        p->unhide[i]->shadow_by = DBREG_SH_NONE;
        pin_charge_set_locked(p->unhide[i], zdir_entry(p->unhide[i]));
        if ((p->unhide[i]->kind & ZDIR_K_STORED) && zdir_entry(p->unhide[i]) && p->vname) {
            dbreg_view_t *rv = dbreg_view_get(p->vname, false);
            if (rv) store_unhide_locked(rv, p->unhide[i]);       /* (round 3: dplan_finish() tried to make the room; with none the zone leaves memory) */
        }
    }
    for (size_t i = 0; i < p->nadd; i++) {
        zdir_elem_t *old = zdir_insert(d, p->add[i]);
        if (elem_has_alias(p->add[i]) || (old && elem_has_alias(old))) p->alias_touch = true;
        if (old && zdir_goes_to_garbage(old)) garb_elem(&g_garb, old);
    }
    for (size_t i = 0; i < p->nrem; i++) {
        if (elem_has_alias(p->rem[i])) p->alias_touch = true;
        (void)zdir_remove(d, p->rem[i]);
        if (zdir_goes_to_garbage(p->rem[i])) garb_elem(&g_garb, p->rem[i]);
    }
    if (p->tick_set) zdir_tick_publish(d, p->tick);
    p->tick = NULL;
}

/* The tick list and the room in the index of a plan whose rem / add are final.  false: out of memory. */
static bool dplan_finish(dplan_t *p) {
    if (p->nrem > 1) qsort(p->rem, p->nrem, sizeof(*p->rem), cmp_ptr);
    bool changed = p->full_tick;
    /* (an element that the list holds ticks: the kind of its entry decided when it entered the list, and an entry is replaced only with full_tick, see zdir_ticks().
     * So a removed element in the list is found here, and the list never keeps an element that goes to the garbage.  The unit tests check it on the list.) */
    for (size_t i = 0; i < p->nrem && !changed; i++) changed = zdir_ticks(p->rem[i]);
#ifdef KARIDNS_UNIT_TEST
    const zdir_tick_t *ot = atomic_load_explicit(&p->dir->tick, memory_order_relaxed);
    for (size_t i = 0; ot && p->nrem && !p->full_tick && i < ot->n; i++)
        if (ptr_in_sorted(p->rem, p->nrem, ot->e[i]) && !zdir_ticks(ot->e[i])) {
            fprintf(stderr, "dplan_finish: %s leaves the index, is in the tick list and does not tick\n", ot->e[i]->name);
            abort();
        }
#endif
    for (size_t i = 0; i < p->nadd && !changed; i++) changed = zdir_ticks(p->add[i]);
    /* The list that can fail first, then the room: a failure of the second leaves the old table and the old list.  (A plan of a later
     * view that fails after this one's table grew leaves a bigger table with the same elements, and it has room for the retry: the
     * retry does not build it again.) */
    if (changed) {
        if (!zdir_tick_make(p->dir, p->full_tick, p->rem, p->nrem, p->add, p->nadd, &p->tick)) return false;
        p->tick_set = true;
    }
    /* (round 3) the zones of the store that come back go into the attach table: room is made for them here, before anything changes.  Best effort (review L3): no room is not a failure of the
     * plan (it would stop the publication of every view); store_unhide_locked() takes the zone out of memory when the table has no room, and a query attaches it from the store. */
    if (p->nst_unhide && dbdir()) (void)dbdir()->attach_reserve(p->nst_unhide);
    return zdir_reserve(p->dir, p->nadd);
}

static bool dplan_hide_push(dplan_t *p, zdir_elem_t *z, uint8_t by) {
    if (p->nhide == p->caphide) {
        size_t nc = p->caphide ? p->caphide * 2 : 8;
        struct dplan_hide *nh = realloc(p->hide, nc * sizeof(*nh));
        if (!nh) return false;
        p->hide = nh;
        p->caphide = nc;
    }
    p->hide[p->nhide].z = z;
    p->hide[p->nhide].by = by;
    p->nhide++;
    return true;
}

static bool dplan_push(zdir_elem_t ***a, size_t *n, size_t *cap, zdir_elem_t *e) {
    if (!dbreg_queue_reserve(a, *n, cap)) return false;
    (*a)[(*n)++] = e;
    return true;
}

/* The consumers of the catalog zones that leave (their entries have members): the members they created leave with them, and the DB
 * zone that a member hid comes back (unless the name is taken meanwhile).  A member that hides a DB zone leaves in any case (D17-1).  false: out of memory. */
static bool dplan_drop_members(dplan_t *p, const char *vname, zone_db_entry_t *const *gone, size_t ngone) {
    zdir_iter_t it = { atomic_load_explicit(&p->dir->tab, memory_order_relaxed), 0 };
    burst_yield_t by = BURST_YIELD_INIT;
    for (zdir_elem_t *e; (e = zdir_iter_next(&it));) {
        zone_db_entry_t *en = zdir_entry(e);
        burst_yield(&by);
        if (!en || !en->is_catalog_member) continue;
        bool owned = false;
        for (size_t j = 0; j < ngone && !owned; j++)
            owned = strcasecmp(zone_entry_catalog_owner(en), gone[j]->domain) == 0;
        /* D17-1: a DB zone of this name that the member hid comes back (unless the name is taken meanwhile) */
        dbreg_zone_t *hz = dbreg_hidden_zone_locked(vname, en->domain, DBREG_SH_CATALOG);
        if (!owned && !hz) continue;
        if (owned) syslog(LOG_INFO, "[Catalog] Removed member '%s': its catalog zone '%s' left the database", en->domain, zone_entry_catalog_owner(en));
        else syslog(LOG_WARNING, "[Catalog] member '%s' of catalog zone '%s' (view '%s') is removed: the database of this server has a zone of this name", en->domain, zone_entry_catalog_owner(en), vname);
        if (!dplan_push(&p->rem, &p->nrem, &p->caprem, e)) return false;
        p->member_left = true;
        if (!names_add(&p->left, &p->nleft, &p->capleft, en->domain)) return false;
        if (hz && hz != e) {
            /* (round 3: a zone of the store is never put in the index of the heap directory: it was reachable there after its delete retired it; it goes back into the attach table) */
            if ((hz->kind & ZDIR_K_STORED) ? (p->nst_unhide++, !dplan_push(&p->unhide, &p->nunhide, &p->capunhide, hz))
                                           : (!dplan_push(&p->add, &p->nadd, &p->capadd, hz) || !dplan_push(&p->unhide, &p->nunhide, &p->capunhide, hz))) return false;
            syslog(LOG_NOTICE, "[DB] zone %s (view '%s') is served from the DB again: the catalog member is gone", hz->name, vname);
        }
    }
    return true;
}

/* a catalog consumer of the database, whether it has members or not */
static bool entry_is_db_consumer(const zone_db_entry_t *e) {
    if (!dbreg_entry_is_db_secondary(e)) return false;
    rcu_aux_read_lock();
    const zone_config_t *const dc = atomic_load_explicit(&e->dbcfg, memory_order_acquire);
    const bool cat = dc && dc->is_catalog;
    rcu_aux_read_unlock();
    return cat;
}

/* The plan for the queued changes of one view.  false: out of memory.  Nothing is changed by it: what has to be put in force with the
 * change (the CoO intentions of a consumer that leaves, the DB zones that an element of the index hides) is recorded in the plan. */
static bool dplan_db(dplan_t *p, dbreg_view_t *rv, const char *vname) {
    zdir_t *d = p->dir;
    p->vname = vname;
    p->gone = malloc((rv->n_removes + rv->n_repl + 1) * sizeof(*p->gone));   /* entries that leave: for the catalog consumers among them */
    if (!p->gone) return false;
    zone_db_entry_t **gone = p->gone;
    bool ok = true;
    p->full_tick = rv->tick_full;                           /* (an element of the index got a ticking entry: dbreg_commit()) */
    /* removals that are in the index */
    for (size_t i = 0; ok && i < rv->n_removes; i++) {
        zdir_elem_t *r = rv->removes[i];
        if (zdir_lookup(d, r->name) != r) continue;
        ok = dplan_push(&p->rem, &p->nrem, &p->caprem, r);
        zone_db_entry_t *en = zdir_entry(r);
        p->catalog_left = p->catalog_left || entry_is_db_consumer(en);
        if (en && zone_xr(en)->catalog_member_count > 0) gone[p->ngone++] = en;
    }
    for (const zdir_gent_t *n = rv->repl; ok && n; n = n->next) {
        if (n->served) {
            p->full_tick = true;                            /* a kind of zone may have changed with the entry */
            p->repl_changes += 2;
            p->catalog_left = p->catalog_left || entry_is_db_consumer(n->entry);
        }
        if (n->served && zone_xr(n->entry)->catalog_member_count > 0) gone[p->ngone++] = n->entry;
    }
    /* B7b: a catalog consumer that leaves (its row was deleted or it became another kind of zone) takes the member zones it
     * created with it, as a configured catalog zone's members go at the next reconfiguration */
    if (ok && (p->ngone > 0 || rv->tick_full)) ok = dplan_drop_members(p, vname, gone, p->ngone);
    if (ok && p->nrem > 1) qsort(p->rem, p->nrem, sizeof(*p->rem), cmp_ptr);
    /* additions that are still wanted and not in the index yet */
    for (size_t i = 0; ok && i < rv->n_adds; i++) {
        zdir_elem_t *a = rv->adds[i];
        if ((a->flags & ZDIR_F_DELETED) || (a->kind & ZDIR_K_STORED) || (!zdir_entry(a) && zdir_st_failed(atomic_load_explicit(&a->state, memory_order_relaxed))) || a->shadowed || dbreg_find(rv, a->name, a->hash) != a) continue;
        zdir_elem_t *ex = zdir_lookup(d, a->name);
        if (ex == a) continue;
        if (ex && !(p->nrem && ptr_in_sorted(p->rem, p->nrem, ex))) {
            zone_db_entry_t *xe = zdir_entry(ex);
            bool cat = xe && xe->is_catalog_member;          /* (No way to either is known: no member is made over a registered DB zone (D17-1), and the rebuild that puts a zone of karidns.conf into the index marks the registry's zones and drops the queue, and a commit after it looks at that index) */
            ok = dplan_hide_push(p, a, entry_is_replica(xe) ? DBREG_SH_REPLICA : cat ? DBREG_SH_CATALOG : DBREG_SH_CONFIG);
            continue;
        }
        ok = dplan_push(&p->add, &p->nadd, &p->capadd, a);
    }
    return ok && dplan_finish(p);
}

int snapshot_apply_db_delta(void) {
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    sold_reap_locked();
    if (atomic_load_explicit(&g_dbreg_pending, memory_order_relaxed) == 0 && !atomic_load_explicit(&g_garb_force, memory_order_relaxed)) {
        pthread_mutex_unlock(&g_zone_db_rebuild_lock);
        return 0;
    }
    zone_db_snapshot_t *old_snap = atomic_load_explicit(&g_zone_db_active, memory_order_acquire);
    if (!old_snap) {                              /* no snapshot yet: the first full rebuild reads the registry */
        pthread_mutex_unlock(&g_zone_db_rebuild_lock);
        return 0;
    }
    zone_db_snapshot_t *ns = snap_clone_locked(old_snap);
    dplan_t *plans = ns ? calloc(old_snap->view_count ? old_snap->view_count : 1, sizeof(*plans)) : NULL;
    bool ok = plans != NULL;
    for (size_t v = 0; ok && v < old_snap->view_count; v++) {
        view_snapshot_t *vs = &ns->views[v];
        dbreg_view_t *rv = dbreg_view_get(vs->name, false);
        if (!rv || (!rv->n_removes && !rv->n_adds && !rv->n_repl && !rv->tick_full)) continue;
        dplan_t *p = &plans[v];
        if (!vs->dir && !(vs->dir = zdir_new())) {      /* a view that had no zones (the new snapshot's reference of the directory) */
            ok = false;
            break;
        }
        p->dir = vs->dir;
        ok = dplan_db(p, rv, vs->name);
    }
    if (!ok) {
        for (size_t v = 0; plans && v < old_snap->view_count; v++) dplan_free(&plans[v]);
        free(plans);
        free_zone_db_snapshot(ns);
        pthread_mutex_unlock(&g_zone_db_rebuild_lock);
        syslog(LOG_ERR, "[DB] out of memory publishing the zone changes; they are kept for the next try");
        return -1;
    }
    /* nothing can fail from here on */
    int changes = 0;
    bool alias_touch = false, member_left = false, catalog_left = false;
    struct { char *view; char **z; size_t n; } *left = NULL;
    size_t nleft = 0;
    for (size_t v = 0; v < old_snap->view_count; v++) {
        dplan_t *p = &plans[v];
        if (!p->dir) continue;
        if (p->nleft) {                                            /* (no memory: the pass deletes the copies, as before 0.8) */
            if (!left) left = calloc(old_snap->view_count, sizeof(*left));
            char *const vn = left ? strdup(ns->views[v].name) : NULL;
            if (vn) {
                left[nleft].view = vn;
                left[nleft].z = p->left;
                left[nleft++].n = p->nleft;
                p->left = NULL;
                p->nleft = p->capleft = 0;
            }
        }
        dbreg_view_t *rv = dbreg_view_get(ns->views[v].name, false);
        /* a zone that leaves publishes nothing, so the zones whose glue came from it are told here: their cached
         * responses would keep the addresses of a zone that is gone (zone_glue_refresh_dependents() of the tick) */
        if (rv->n_removes > 0 || p->nrem > 0) atomic_store_explicit(&g_glue_dirty, true, memory_order_release);
        for (size_t i = 0; i < p->nadd; i++)                       /* the zones that come into the index with this delta (an element with data: a zone that is out of memory has no glue to give) */
            if (zdir_entry(p->add[i])) zone_glue_note_arrival(ns->views[v].name, p->add[i]->name);
        changes += (int)(p->nrem + p->nadd + p->repl_changes);
        dplan_apply(p);
        alias_touch = alias_touch || p->alias_touch;
        member_left = member_left || p->member_left;
        catalog_left = catalog_left || p->catalog_left;
        dplan_free(p);
    }
    free(plans);
    uint64_t retire_epoch = rcu_writer_publish(&g_zone_db_active, ns);
    old_snap->retire_epoch = retire_epoch;
    for (size_t v = 0; v < g_dbreg_nviews; v++) {                  /* (the index has them now) */
        dbreg_view_t *const rv = &g_dbreg_views[v];
        for (size_t i = 0; rv->refd && i < rv->n_adds; i++)
            if (refused_over(rv->adds[i]) && dbreg_find(rv, rv->adds[i]->name, rv->adds[i]->hash) == rv->adds[i]) refused_drop_locked(rv, rv->adds[i]->name);      /* (not one that left, whose name is refused since) */
    }
    dbreg_pending_drop_locked();
    (void)sold_published_locked(retire_epoch);    /* (round 3 review, Low 1: the elements of the store that the published ones replaced go when the readers from before are gone) */
    gc_retire_locked(old_snap);
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    /* 0.7 B2: a zone with ALIAS records came into the index or left it, and the snapshot that says so is published: the alias thread looks again.  A delta of
     * zones without ALIAS (a warm-up of a million database zones) asks for no scan. */
    if (alias_touch) alias_notify();
    /* 0.8: the members of a catalog whose row was deleted, and those whose name a zone of the database took: their copies go at once (the ingest thread is the one that could bring them back) */
    const xfr_store_ops_t *const lo = atomic_load_explicit(&g_xfr_ops, memory_order_acquire);
    for (size_t i = 0; i < nleft; i++) {
        if (lo && lo->leave_begin) lo->leave_end(lo->leave_begin(left[i].view, (const char *const *)left[i].z, left[i].n), true);
        names_free(left[i].z, left[i].n);
        free(left[i].view);
    }
    free(left);
    if (member_left || catalog_left) dbreg_db_secondary_gone();      /* (now that the snapshot does not have it: the pass that dbreg_delete() asked for may have seen the consumer there, whose members were not known) */
    if (member_left) replica_name_free();

    gc_start_pending();
    return changes;
}

/* ---- 0.8 B3: the zones of the feeds of other servers ---- */

/* does the version that the entry serves have an answer to give?  (Or its stored copy: the restore looks at it in a moment) */
static bool replica_answers(const zone_db_entry_t *e) {
    if (atomic_load_explicit(&e->restore_pending, memory_order_acquire)) return true;
    rcu_aux_read_lock();
    const zone_version_t *const v = atomic_load_explicit(&e->rcu.active, memory_order_acquire);
    const bool data = v && v->image && v->image->n_rrs > 0;
    const time_t deadline = zone_expire_deadline((zone_db_entry_t *)e);
    rcu_aux_read_unlock();
    return data && (deadline == 0 || time(NULL) <= deadline);
}

zone_db_entry_t *replica_entry_new(const server_config_t *cfg, const char *view, const char *name, const char *feed) {
    zone_db_entry_t *const e = create_new_zone_entry(name, view);
    if (!e) return NULL;
    const replicate_t *const r = feed ? cfg_find_replicate(cfg, view, feed) : NULL;
    e->source = ZONE_SRC_REPLICA;
    e->kind = ZONE_KIND_SECONDARY;
    e->is_secondary = true;
    ixfr_history_set_depth(e, ixfr_history_effective(cfg, r ? r->zone : NULL));
    zone_x_t *const x = zone_x(e);           /* (never NULL: it is made with the entry) */
    if (feed) atomic_store_explicit(&x->replica_feed, zone_view_name(feed), memory_order_release);
    if (!r) replica_entry_feed(e, NULL);
    return e;
}

void replica_entry_feed(zone_db_entry_t *e, const char *feed) {
    zone_x_t *const x = zone_x(e);
    if (feed) atomic_store_explicit(&x->replica_feed, zone_view_name(feed), memory_order_release);
    atomic_store_explicit(&x->replica_held, feed ? 0 : (int64_t)time(NULL), memory_order_release);
}

/* Who has the name; the lock is held, and the snapshot is that of the configuration in force.  e: the replica that has it, or NULL.  A zone of the database that cannot answer yet leaves a replica
 * that does where it is, as it leaves a member of a catalog (catalog_member_blocked()) */
static replica_holder_t replica_holder_locked(const view_snapshot_t *vs, const char *name, const zone_db_entry_t *e) {
    const zdir_elem_t *const el = vs->dir ? zdir_lookup(vs->dir, name) : NULL;
    const size_t klen = zone_key_len(name);
    if ((el && (el->kind & (ZDIR_K_STATIC | ZDIR_K_SHARED))) || zdir_ivdb_src(vs, calc_fnv1a_strn(name, klen), name, klen)) return REPLICA_NAME_CONFIG;
    const int own = dbreg_own_zone(vs->name, name, true);
    if (own == DBREG_OWN_READY || (own == DBREG_OWN_KNOWN && !(e && replica_answers(e)))) return REPLICA_NAME_DB;
    const zone_db_entry_t *const has = zdir_entry(el);
    if (has && has->is_catalog_member) return REPLICA_NAME_MEMBER;
    if (el && !entry_is_replica(has)) {              /* a zone that the database has let go, and the delta has not taken out yet: soon */
        atomic_store_explicit(&g_replica_recheck, true, memory_order_release);
        return REPLICA_NAME_DB;
    }
    return el && has != e ? REPLICA_NAME_REPLICA : REPLICA_NAME_FREE;
}

/* The snapshot, when it was built from the configuration that is in force; else what it says about the names of the configuration is old */
static zone_db_snapshot_t *replica_snap_locked(void) {
    zone_db_snapshot_t *const snap = atomic_load_explicit(&g_zone_db_active, memory_order_acquire);
    rcu_aux_read_lock();
    const server_config_t *const cfg = acquire_config_snapshot();
    const bool now = snap && cfg && snap->built_cfg == cfg && snap->built_gen == cfg->generation;
    rcu_aux_read_unlock();
    return now ? snap : NULL;
}

bool replica_is_local(const char *view, const char *name) {
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    zone_db_snapshot_t *const snap = replica_snap_locked();
    const view_snapshot_t *const vs = snap ? snapshot_find_view(snap, view) : NULL;
    const zone_db_entry_t *const e = vs && vs->dir ? zdir_entry(zdir_lookup(vs->dir, name)) : NULL;
    const replica_holder_t h = vs ? replica_holder_locked(vs, name, entry_is_replica(e) ? e : NULL) : REPLICA_NAME_FREE;
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return h == REPLICA_NAME_CONFIG || h == REPLICA_NAME_DB;
}

const zone_db_entry_t *replica_of_name(const char *view, const char *name, bool locked) {
    if (!locked) pthread_mutex_lock(&g_zone_db_rebuild_lock);
    const zdir_t *const d = dbreg_active_dir_locked(view);
    const zdir_elem_t *const el = d && d->replicas ? zdir_lookup(d, name) : NULL;
    const zone_db_entry_t *const e = el && view_owns_elem(el) && entry_is_replica(zdir_entry(el)) ? zdir_entry(el) : NULL;
    if (!locked) pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return e;
}

bool replica_copy_goes(const char *view, const char *name, bool (*goes)(void *ud, const char *name, bool local), void *ud) {
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    const zone_db_entry_t *const e = replica_of_name(view, name, true);
    zone_db_snapshot_t *const snap = replica_snap_locked();
    const view_snapshot_t *const vs = snap ? snapshot_find_view(snap, view) : NULL;
    const replica_holder_t h = vs ? replica_holder_locked(vs, name, e) : REPLICA_NAME_FREE;
    const bool local = h == REPLICA_NAME_CONFIG || h == REPLICA_NAME_DB;
    bool go = goes ? !e || goes(ud, name, local) : !e && local;
    if (!go && !goes && !e) {
        rcu_aux_read_lock();
        const server_config_t *const cfg = acquire_config_snapshot();
        const view_config_t *v = cfg ? cfg->views : NULL;
        while (v && !(v->name && strcasecmp(v->name, view) == 0)) v = v->next;
        go = cfg && !(v && v->replicates);
        rcu_aux_read_unlock();
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return go;
}

/* The zone of the database that comes into its place, when there is one: into the index, or back into the table of the attached zones for one of the store (as dplan_drop_members() does; what of the
 * store is not in memory a query finds there).  Also one that is not marked: a rebuild that found no memory has taken the marks away.  false: no memory */
static bool replica_gives_way(dplan_t *p, const char *name) {
    dbreg_view_t *const rv = dbreg_view_get(p->vname, false);
    dbreg_zone_t *const z = rv ? dbreg_find(rv, name, zdir_name_hash(name)) : NULL;
    if (!z || !dbreg_zone_known(z) || (z->shadowed && z->shadow_by != DBREG_SH_REPLICA)) return true;
    if (z->shadowed) syslog(LOG_NOTICE, "[DB] zone %s (view '%s') is served from the DB: the %s is gone", z->name, p->vname, dbreg_sh_text(DBREG_SH_REPLICA) + 2);
    if (z->kind & ZDIR_K_STORED) p->nst_unhide++;
    else if (!dplan_push(&p->add, &p->nadd, &p->capadd, z)) return false;
    return !z->shadowed || dplan_push(&p->unhide, &p->nunhide, &p->capunhide, z);
}

/* The only place that takes a replica out of a directory, and not without asking (a rebuild makes a new directory: replicas_carry()).  false: no memory */
static bool replica_take_out(dplan_t *p, const view_snapshot_t *vs, const replica_change_t *c, size_t i) {
    zdir_elem_t *const el = zdir_lookup(p->dir, c->look[i]);
    zone_db_entry_t *const e = zdir_entry(el);
    c->left[i] = !entry_is_replica(e);
    if (c->left[i]) return true;
    const replica_holder_t h = replica_holder_locked(vs, c->look[i], e);
    if (!c->goes(c->ud, c->look[i], h == REPLICA_NAME_CONFIG || h == REPLICA_NAME_DB)) return true;
    c->left[i] = true;
    if (h == REPLICA_NAME_DB) atomic_store(&g_replica_refused, true);
    return dplan_push(&p->rem, &p->nrem, &p->caprem, el) && replica_gives_way(p, el->name);
}

int snapshot_apply_replicas(const replica_change_t *c) {
    dplan_t p = { 0 };
    burst_yield_t by = BURST_YIELD_INIT;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    zone_db_snapshot_t *const old_snap = replica_snap_locked();
    zone_db_snapshot_t *const ns = old_snap ? snap_clone_locked(old_snap) : NULL;
    view_snapshot_t *const vs = ns ? snapshot_find_view(ns, c->view) : NULL;
    int rc = !old_snap || (ns && !vs) ? 1 : ns ? 0 : -1;
    if (rc == 0 && !vs->dir && !(vs->dir = zdir_new())) rc = -1;
    if (rc == 0) p.dir = vs->dir;
    p.vname = c->view;
    for (size_t i = 0; rc == 0 && i < c->nlook; i++) {
        burst_yield(&by);
        if (!replica_take_out(&p, vs, c, i)) rc = -1;
    }
    const size_t ndb = p.nadd;                       /* (the first ones are zones of the database) */
    for (size_t i = 0; rc == 0 && i < c->nadd; i++) {
        burst_yield(&by);
        c->held[i] = (uint8_t)replica_holder_locked(vs, c->add[i]->domain, c->add[i]);
        if (c->held[i] == REPLICA_NAME_DB || c->held[i] == REPLICA_NAME_MEMBER) atomic_store(&g_replica_refused, true);
        if (c->held[i] != REPLICA_NAME_FREE) continue;
        zdir_elem_t *const el = zdir_elem_new_owned(c->add[i], ZDIR_K_BORROWED, (int64_t)atomic_load_explicit(&p.dir->live, memory_order_relaxed) + (int64_t)p.nadd);
        if (el && dplan_push(&p.add, &p.nadd, &p.capadd, el)) continue;
        free(el);
        rc = -1;
    }
    if (rc == 0 && !dplan_finish(&p)) rc = -1;
    const bool change = rc == 0 && (p.nrem || p.nadd);
    if (!change) {                                   /* (the elements that were made do not have their entries yet: ZDIR_K_BORROWED) */
        for (size_t i = ndb; i < p.nadd; i++) free(p.add[i]);
        dplan_free(&p);
        free_zone_db_snapshot(ns);
        pthread_mutex_unlock(&g_zone_db_rebuild_lock);
        return rc;
    }
    /* nothing can fail from here on.  A new zone of a feed has nothing to give to the glue of others before its first version, which says that itself */
    for (size_t i = ndb; i < p.nadd; i++) p.add[i]->kind &= (uint8_t)~ZDIR_K_BORROWED;
    if (p.nadd > ndb) p.dir->replicas = true;
    if (p.nrem) atomic_store_explicit(&g_glue_dirty, true, memory_order_release);
    for (size_t i = 0; i < ndb; i++) if (zdir_entry(p.add[i])) zone_glue_note_arrival(c->view, p.add[i]->name);
    const bool names_free = p.nrem != 0;
    dplan_apply(&p);
    dplan_free(&p);
    const uint64_t retire_epoch = rcu_writer_publish(&g_zone_db_active, ns);
    old_snap->retire_epoch = retire_epoch;
    gc_retire_locked(old_snap);
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    if (p.alias_touch) alias_notify();
    if (names_free && atomic_load(&g_catalog_skipped) != 0) atomic_store_explicit(&g_catalog_recheck, true, memory_order_release);      /* (a catalog may list one of the names) */
    gc_start_pending();
    return 0;
}

#ifdef KARIDNS_UNIT_TEST
/* tests: publishes a copy of the active snapshot as a database delta does (another snapshot, the same zones, no rebuild: g_zone_db_rebuild_gen stays) */
bool snapshot_test_publish_copy(void) {
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    zone_db_snapshot_t *old_snap = atomic_load_explicit(&g_zone_db_active, memory_order_acquire);
    zone_db_snapshot_t *ns = old_snap ? snap_clone_locked(old_snap) : NULL;
    if (!ns) {
        pthread_mutex_unlock(&g_zone_db_rebuild_lock);
        return false;
    }
    old_snap->retire_epoch = rcu_writer_publish(&g_zone_db_active, ns);
    gc_retire_locked(old_snap);
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    gc_start_pending();
    return true;
}
#endif

bool dbreg_walk(dbreg_cursor_t *cur, dbreg_walk_cb cb, void *ud) {
    bool done = true;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    const uint64_t ug = atomic_load_explicit(&g_walk_unlink_gen, memory_order_relaxed), gg = atomic_load_explicit(&g_walk_grow_gen, memory_order_relaxed);
    if (!cur->started) {
        cur->started = true;
    } else if (cur->grow_gen != gg) {            /* the tables were rehashed: the chains are not the ones the position was taken in; the view starts again */
        cur->bucket = 0;
        cur->skip = 0;
    } else if (cur->unlink_gen != ug) {          /* a zone left a chain: the ordinal may be one too far; the chain starts again */
        cur->skip = 0;
    }
    cur->unlink_gen = ug;
    cur->grow_gen = gg;
    while (done && cur->view < g_dbreg_nviews) {
        const dbreg_view_t *rv = &g_dbreg_views[cur->view];
        while (done && cur->bucket < rv->nb) {
            size_t i = 0;
            for (const dbreg_zone_t *z = rv->tab[cur->bucket]; z; z = z->next, i++) {
                if (i < cur->skip) continue;
                if (!cb(ud, rv->name, z)) {
                    cur->skip = i;
                    done = false;
                    break;
                }
            }
            if (done) {
                cur->bucket++;
                cur->skip = 0;
            }
        }
        if (done) {
            cur->view++;
            cur->bucket = 0;
            cur->skip = 0;
        }
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return done;
}

int dbreg_feed_look(const dbreg_zone_t *z, uint64_t *key) {
    const zone_db_entry_t *const e = zdir_entry(z);
    *key = 0;
    if ((z->flags & ZDIR_F_DELETED) || (e && e->source != ZONE_SRC_DB)) return -1;
    if (e && e->is_secondary) {
        if (z->shadowed) return -1;                            /* (the zone that hides it is in the snapshot, and a secondary of the database is not in the feeds without it) */
        rcu_aux_read_lock();
        const zone_config_t *const c = atomic_load_explicit(&e->dbcfg, memory_order_acquire);
        const int r = c && c->is_catalog ? DBREG_FEED_CATALOG : DBREG_FEED_SECONDARY;
        rcu_aux_read_unlock();
        return r;
    }
    if (!e && (z->kind & ZDIR_K_STORED)) return -1;            /* (on its way into memory, or out of it) */
    if (z->shadowed || !dbreg_zone_known(z)) {
        if (z->shadowed || z->last_result == DBREG_REJECTED) *key = DBREG_FEED_NEVER;
        return 0;
    }
    if (e && (atomic_load_explicit(&e->updated, memory_order_relaxed) || !z->digest)) *key = atomic_load_explicit(&e->publish_order, memory_order_seq_cst) << 1;      /* (a dynamic UPDATE changed it, and the digest is that of the database: never odd) */
    else *key = dbreg_feed_key(z->digest);
    return *key != 0;
}

int dbreg_feed_one(const char *view, const char *name, uint64_t *key, zone_ext_shared_t **sh) {
    int r = -1;
    *key = 0;
    *sh = NULL;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    const dbreg_view_t *const rv = dbreg_view_get(view, false);
    const dbreg_zone_t *const z = rv ? dbreg_find(rv, name, zdir_name_hash(name)) : NULL;
    if (z) r = dbreg_feed_look(z, key);
    if (r == 1) {
        rcu_aux_read_lock();
        if ((*sh = zdir_entry(z) ? store_entry_settings(zdir_entry(z)) : zdir_settings(z, NULL)) != NULL) zone_ext_shared_ref(*sh);
        rcu_aux_read_unlock();
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return r;
}

void dbreg_each_named(const char *view, const char *name, dbreg_walk_cb cb, void *ud) {
    const uint32_t h = zdir_name_hash(name);
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    for (size_t v = 0; v < g_dbreg_nviews; v++) {
        const dbreg_view_t *rv = &g_dbreg_views[v];
        const dbreg_zone_t *z = view && strcasecmp(rv->name, view) != 0 ? NULL : dbreg_find(rv, name, h);
        if (z && !cb(ud, rv->name, z)) break;
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
}

static int attached_cmp(const void *a, const void *b) {
    const dbreg_attached_t *x = a, *y = b;
    return x->pos < y->pos ? -1 : x->pos > y->pos;
}
/* z is listed when the attach table has it and no published element of the heap directory has taken its place.  false: out of memory */
static bool attached_push(dbreg_attached_t **out, size_t *n, zdir_elem_t *z) {
    const dbdir_ops_t *ops = dbdir();
    if (!(z->kind & ZDIR_K_STORED) || !zdir_entry(z) || atomic_load_explicit(&z->state, memory_order_acquire) == ZDIR_ST_REPLACED) return true;
    const size_t pos = ops->attach_pos(z);
    if (pos == SIZE_MAX) return true;
    dbreg_attached_t *na = realloc(*out, (*n + 1) * sizeof(*na));
    if (!na) return false;
    na[*n] = (dbreg_attached_t){ .el = z, .pos = pos };
    *out = na;
    ++*n;
    return true;
}
bool dbreg_attached_named(const char *view, const char *name, dbreg_attached_t **out, size_t *n) {
    const uint32_t h = zdir_name_hash(name);
    bool ok = true;
    *out = NULL;
    *n = 0;
    if (!dbdir()) return true;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    for (size_t v = 0; ok && v < g_dbreg_nviews; v++) {
        dbreg_view_t *rv = &g_dbreg_views[v];
        if (view && strcasecmp(rv->name, view) != 0) continue;
        zdir_elem_t *z = dbreg_find(rv, name, h);
        if (z) ok = attached_push(out, n, z);
        for (size_t i = 0; ok && i < rv->n_sold; i++)                /* (one that has left the registry and answers until the next delta is published) */
            if (rv->sold[i].z->hash == h && domain_names_match_ci(rv->sold[i].z->name, name)) ok = attached_push(out, n, rv->sold[i].z);
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    if (*n > 1) qsort(*out, *n, sizeof(**out), attached_cmp);
    return ok;
}

/* 0.6.2: the counts of karictl dbstatus walk every element of the registry.  Under one hold of g_zone_db_rebuild_lock that took 23-37 ms per walk
 * at 1M zones (four walks per dbstatus), and the ingest thread, which takes the lock for every fetch and install and is the one that answers the
 * queries for zones out of memory, waited for all of it: queries parked for 0.1-0.9 s while a script polled dbstatus.  The walk now lets the lock
 * go after every DBREG_COUNT_SLICE elements (whole buckets).  An element added to a bucket already passed, or taken out of one not reached yet,
 * changes the counts as it would one moment later: a report, not an invariant.  A rehash in between moves elements to other buckets, so the
 * counts start again (reset); after DBREG_COUNT_RESTARTS of those the rest is counted in one hold. */
#define DBREG_COUNT_SLICE 4096
#define DBREG_COUNT_RESTARTS 3
typedef void (*dbreg_count_fn)(const dbreg_zone_t *z, void *ud);
#ifdef KARIDNS_UNIT_TEST
void (*g_count_walk_between)(void);           /* tests: called between two slices of dbreg_count_walk(), the lock let go */
void dbreg_test_bump_grow_gen(void) { atomic_fetch_add_explicit(&g_walk_grow_gen, 1, memory_order_relaxed); }   /* tests: as a rehash does */
#endif
STATIC_TEST void dbreg_count_walk(dbreg_count_fn fn, void (*reset)(void *ud), void *ud) {
    size_t v = 0, b = 0;
    uint64_t gg = 0;
    int restarts = 0;
    for (bool first = true;; first = false) {
        pthread_mutex_lock(&g_zone_db_rebuild_lock);
        const uint64_t now_gg = atomic_load_explicit(&g_walk_grow_gen, memory_order_relaxed);
        if (!first && now_gg != gg && restarts <= DBREG_COUNT_RESTARTS) {
            restarts++;
            reset(ud);
            v = b = 0;
        }
        gg = now_gg;
        const bool to_the_end = restarts > DBREG_COUNT_RESTARTS;
        size_t seen = 0;
        while (v < g_dbreg_nviews && (to_the_end || seen < DBREG_COUNT_SLICE)) {
            dbreg_view_t *rv = &g_dbreg_views[v];
            if (b >= rv->nb) {
                v++;
                b = 0;
                continue;
            }
            for (const dbreg_zone_t *z = rv->tab[b]; z; z = z->next, seen++) fn(z, ud);
            b++;
        }
        const bool done = v >= g_dbreg_nviews;
        pthread_mutex_unlock(&g_zone_db_rebuild_lock);
        if (done) return;
#ifdef KARIDNS_UNIT_TEST
        if (g_count_walk_between) g_count_walk_between();
#endif
        /* a pause, so that a thread that waits for the lock gets it: without one this thread took the lock again before the waiter (woken, not yet
         * running) could, and the ingest thread waited through the whole walk as before (dtrace: up to 104 ms, no hold above 3 ms) */
        const struct timespec pause = { 0, 50000 };
        nanosleep(&pause, NULL);
    }
}

typedef struct { size_t n, rb; } dirb_t;
static void dirb_fn(const dbreg_zone_t *z, void *ud) {
    dirb_t *a = ud;
    a->n++;
    a->rb += sizeof(*z) + strlen(z->name) + 1 + (z->digest ? 32 : 0);
}
static void dirb_reset(void *ud) { memset(ud, 0, sizeof(dirb_t)); }

/* What the directory costs (D1a, design 3.1): the registry's elements (header, name, error text) and its hash tables, and the index tables of
 * the views of the active snapshot (and their tick lists), in bytes as requested from malloc.  The entries and their images are not in it. */
void dbreg_dir_bytes(size_t *elements, size_t *registry_bytes, size_t *index_bytes) {
    dirb_t a = { 0, 0 };
    dbreg_count_walk(dirb_fn, dirb_reset, &a);
    size_t n = a.n, rb = a.rb, ib = 0;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);                 /* the tables themselves: O(views) */
    for (size_t v = 0; v < g_dbreg_nviews; v++) {
        dbreg_view_t *rv = &g_dbreg_views[v];
        rb += rv->nb * sizeof(*rv->tab) + rv->cap_adds * sizeof(*rv->adds) + rv->cap_removes * sizeof(*rv->removes) + rv->cap_sold * sizeof(*rv->sold);
    }
    zone_db_snapshot_t *snap = atomic_load_explicit(&g_zone_db_active, memory_order_acquire);
    for (size_t v = 0; snap && v < snap->view_count; v++) {
        const zdir_t *d = snap->views[v].dir;
        if (!d) continue;
        const zdir_tab_t *t = atomic_load_explicit(&d->tab, memory_order_relaxed);
        const zdir_tick_t *tk = atomic_load_explicit(&d->tick, memory_order_relaxed);
        ib += sizeof(*d) + (t ? sizeof(*t) + t->cap * sizeof(t->slot[0]) : 0) + (tk ? sizeof(*tk) + tk->n * sizeof(tk->e[0]) : 0);
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    if (elements) *elements = n;
    if (registry_bytes) *registry_bytes = rb;
    if (index_bytes) *index_bytes = ib;
}

void dbreg_counts(size_t *total, size_t *rejected, size_t *shadowed) {
    size_t t = 0, r = 0, s = 0;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    for (size_t v = 0; v < g_dbreg_nviews; v++) {
        dbreg_view_t *rv = &g_dbreg_views[v];
        for (size_t b = 0; b < rv->nb; b++) {
            for (dbreg_zone_t *z = rv->tab[b]; z; z = z->next) {
                if (dbreg_zone_known(z) && !(z->kind & ZDIR_K_STORED)) t++;
                if (z->last_result == DBREG_REJECTED) r++;
                if (dbreg_zone_known(z) && z->shadowed) s++;
            }
        }
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    if (dbdir()) t += (size_t)dbdir()->counters(0);              /* 0.7 S3: the zones of the store (the elements above are the ones in memory) */
    if (total) *total = t;
    if (rejected) *rejected = r;
    if (shadowed) *shadowed = s;
}

/* D1a milestone 4 (design 12-8): the zones that a dynamic UPDATE changed.  They are kept in memory (never taken out) until the next load from the
 * database replaces them, because the changes exist nowhere else. */
static void upd_fn(const dbreg_zone_t *z, void *ud) {
    const zone_db_entry_t *e = zdir_entry(z);
    if (e && atomic_load_explicit(&e->updated, memory_order_relaxed)) (*(size_t *)ud)++;
}
static void size_reset(void *ud) { *(size_t *)ud = 0; }

size_t dbreg_count_updated(void) {
    size_t n = 0;
    dbreg_count_walk(upd_fn, size_reset, &n);                     /* (in slices: dbreg_count_walk) */
    return n;
}

static void res_fn(const dbreg_zone_t *z, void *ud) {
    dbreg_residency_t *o = ud;
    if (!dbreg_zone_known(z) || z->shadowed || (z->flags & ZDIR_F_DELETED)) return;
    const zone_db_entry_t *e = zdir_entry(z);
    if (z->kind & ZDIR_K_STORED) {                      /* 0.7 S3: counted with the store's zones (dbreg_residency()) */
        if (e) {
            o->resident++;
            o->queries += zone_ctr_get(e, ZCTR_QUERIES);
        }
        return;
    }
    o->total++;
    if (e) {
        o->resident++;
        if (e->source == ZONE_SRC_DB) o->queries += zone_ctr_get(e, ZCTR_QUERIES);
    } else {
        o->absent++;
    }
}
static void res_reset(void *ud) { memset(ud, 0, sizeof(dbreg_residency_t)); }

/* D1a step 7: what the directory holds (karictl dbstatus): zones with and without data, and the queries the zones in memory have answered (plus those of the
 * entries taken out of memory since the start; an entry that a newer version replaced starts its count again).  In slices (dbreg_count_walk). */
void dbreg_residency(dbreg_residency_t *o) {
    memset(o, 0, sizeof(*o));
    dbreg_count_walk(res_fn, res_reset, o);
    if (dbdir()) {                                              /* 0.7 S3: the zones of the store are in the directory; the ones in memory were counted above */
        o->total += (size_t)dbdir()->counters(0);
        o->absent = o->total > o->resident ? o->total - o->resident : 0;
    }
    o->queries += atomic_load_explicit(&g_gone_queries, memory_order_relaxed);
}

typedef struct { size_t t, r, sc, sk; } cnt2_t;
static void cnt2_fn(const dbreg_zone_t *z, void *ud) {
    cnt2_t *c = ud;
    if (dbreg_zone_known(z) && !(z->kind & ZDIR_K_STORED)) c->t++;
    if (z->last_result == DBREG_REJECTED && !(z->kind & ZDIR_K_STORED)) c->r++;       /* (the zones of the store that were rejected are the store's count, below) */
    if (dbreg_zone_known(z) && z->shadowed && z->shadow_by != DBREG_SH_REPLICA) {      /* (behind a replica: it is served in a moment) */
        if (z->shadow_by == DBREG_SH_CATALOG) c->sk++;
        else c->sc++;
    }
}
static void cnt2_reset(void *ud) { memset(ud, 0, sizeof(cnt2_t)); }

void dbreg_counts2(size_t *total, size_t *rejected, size_t *shadowed_config, size_t *shadowed_catalog) {
    cnt2_t c = { 0, 0, 0, 0 };
    dbreg_count_walk(cnt2_fn, cnt2_reset, &c);                    /* (in slices: dbreg_count_walk) */
    if (dbdir()) c.t += (size_t)dbdir()->counters(0);               /* 0.7 S3: the zones of the store (the elements above are the ones in memory) */
    if (dbdir()) c.r += (size_t)dbdir()->counters(3);                /* 0.7 store S5: a rejected zone of the store has no element (its text is in the ring): the store's records that say so */
    if (total) *total = c.t;
    if (rejected) *rejected = c.r;
    if (shadowed_config) *shadowed_config = c.sc;
    if (shadowed_catalog) *shadowed_catalog = c.sk;
}

/* What hides a zone of the store in this view (DBREG_SH_*).  Its record has no flag for it: what the lookups find before the store is asked, or that they do not ask it (0.7 S3).  The lock is held */
static uint8_t view_hides_stored_locked(const view_snapshot_t *vs, const char *name) {
    if (vs->db_none) return DBREG_SH_VIEW;
    const zdir_elem_t *el = vs->dir ? zdir_lookup(vs->dir, name) : NULL;
    const zone_db_entry_t *e = el ? zdir_entry(el) : NULL;
    if (e && e->is_catalog_member && view_owns_elem(el)) return DBREG_SH_CATALOG;
    if (entry_is_replica(e) && view_owns_elem(el)) return DBREG_SH_REPLICA;
    if (el && (el->kind & (ZDIR_K_STATIC | ZDIR_K_SHARED))) return DBREG_SH_CONFIG;
    const size_t klen = zone_key_len(name);
    return zdir_ivdb_src(vs, calc_fnv1a_strn(name, klen), name, klen) ? DBREG_SH_CONFIG : DBREG_SH_NONE;
}

int dbreg_find_info(const char *view, const char *name, dbreg_info_t *out, int max) {
    int n = 0;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    for (size_t v = 0; v < g_dbreg_nviews; v++) {
        dbreg_view_t *rv = &g_dbreg_views[v];
        if (view && strcasecmp(rv->name, view) != 0) continue;
        const dbreg_zone_t *z = dbreg_find(rv, name, zdir_name_hash(name));
        if (!z) continue;
        if (n < max) {
            dbreg_info_t *o = &out[n];
            memset(o, 0, sizeof(*o));
            snprintf(o->view, sizeof(o->view), "%s", rv->name);
            o->source_id = z->source_id;
            o->has_entry = zdir_entry(z) != NULL;
            if (zdir_entry(z)) {
                o->serial = atomic_load_explicit(&zdir_entry(z)->serial, memory_order_relaxed);
                o->refresh = atomic_load_explicit(&zdir_entry(z)->refresh, memory_order_relaxed);
            } else if (z->last_result == DBREG_APPLIED) {     /* no data in memory: what the directory kept (a summary, D1a) */
                o->serial = zdir_serial(z);
                o->refresh = z->refresh;
            }
            o->shadowed = z->shadowed;
            o->shadow_by = z->shadow_by;
            if (!z->shadowed && !dbreg_zone_known(z) && replica_of_name(rv->name, z->name, true)) {      /* (0.8 B3: every version was refused, so the zone of the feed answers) */
                o->shadowed = true;
                o->shadow_by = DBREG_SH_REPLICA;
            }
            o->last_result = dbreg_rejected_locked(rv->name, z) ? DBREG_REJECTED : z->last_result == DBREG_REJECTED ? DBREG_APPLIED : z->last_result;
            o->flags = z->flags;
            (void)dbreg_err_get_locked(rv->name, z->name, (z->kind & ZDIR_K_STORED) ? z->zid : 0xFFFFFFFFu, o->error, sizeof(o->error));
        }
        n++;
    }
    const dbdir_ops_t *dops = dbdir();
    zone_db_snapshot_t *dsnap = dops ? atomic_load_explicit(&g_zone_db_active, memory_order_acquire) : NULL;
    for (size_t v = 0; dsnap && v < dsnap->view_count; v++) {        /* 0.7 S3: a zone of the store that is not in memory has no element: one index lookup */
        const char *vn = dsnap->views[v].name;
        if (!vn || (view && strcasecmp(vn, view) != 0)) continue;
        bool seen = false;
        for (int i = 0; i < n && i < max; i++) seen = seen || strcasecmp(out[i].view, vn) == 0;
        dbdir_rec_t r;
        if (seen || rec_get_locked(dops, vn, name, &r) <= 0) continue;        /* (a busy cell: karictl asks again) */
        if (n < max) {
            dbreg_info_t *o = &out[n];
            memset(o, 0, sizeof(*o));
            snprintf(o->view, sizeof(o->view), "%s", vn);
            o->source_id = r.source_id;
            o->serial = r.serial;
            o->last_result = (r.flags & STORE_F_REJECTED_NEW) ? DBREG_REJECTED : DBREG_APPLIED;
            o->store_state = r.state == 2 /* STORE_STATE_STORED */ ? 1 : 2;
            o->shadow_by = view_hides_stored_locked(&dsnap->views[v], name);
            o->shadowed = o->shadow_by != DBREG_SH_NONE;
            (void)dbreg_err_get_st(vn, name, r.zid, dbreg_err_stamp(&r), o->error, sizeof(o->error));
        }
        n++;
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return n;
}

zone_db_entry_t *dbreg_snapshot_entry(zone_db_snapshot_t *snap, const char *view, const char *name) {
    dbreg_zone_t *want = NULL;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, name, zdir_name_hash(name)) : NULL;
    if (z && zdir_entry(z) && !z->shadowed) want = z;
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    if (!want) return NULL;
    zdir_elem_t *e = zdir_find_exact(snapshot_find_view(snap, view), name);
    return e == want ? zdir_entry(e) : NULL;       /* (want is only compared) */
}

zone_db_entry_t *dbreg_ctl_entry(zone_db_snapshot_t *snap, const char *view, const char *name, bool *held) {
    *held = false;
    zone_db_entry_t *e = dbreg_snapshot_entry(snap, view, name);
    if (e || !dbdir()) return e;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    dbreg_view_t *rv = dbreg_view_get(view, false);
    dbreg_zone_t *z = rv ? dbreg_find(rv, name, zdir_name_hash(name)) : NULL;
    if (z && (z->kind & ZDIR_K_STORED) && !z->shadowed && !(z->flags & ZDIR_F_DELETED) && (e = zdir_entry(z)) != NULL) {
        xfr_entry_hold(e);                             /* (the registry's reference keeps it alive here; dbreg_evict_locked() reads active_axfr under this lock) */
        *held = true;
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return e;
}

/* unit tests, fuzzers: forget every record.  The elements may be in the index of the snapshot that is active (and in its tick list), and
 * they hold the entries it serves: they leave the index (so a delta that shares the directory does not keep pointers to them) and go to
 * the garbage, which the next snapshot to be retired frees when its readers are gone.  (If the new tick list cannot be allocated the
 * old one stays: this is not a production path.) */
void dbreg_reset(void) {
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    g_dbreg_force_full = true;
    dbreg_pending_drop_locked();
    sold_drain_locked();
    zone_db_snapshot_t *active = atomic_load_explicit(&g_zone_db_active, memory_order_acquire);
    for (size_t v = 0; v < g_dbreg_nviews; v++) {
        dbreg_view_t *rv = &g_dbreg_views[v];
        view_snapshot_t *vs = snapshot_find_view(active, rv->name);
        zdir_t *d = vs ? vs->dir : NULL;
        for (size_t b = 0; b < rv->nb; b++) {
            dbreg_zone_t *z = rv->tab[b];
            while (z) {
                dbreg_zone_t *nx = z->next;
                refused_drop_locked(rv, z->name);
                if (z->kind & ZDIR_K_STORED) {
                    if (dbdir()) dbdir()->attach_remove(z);          /* 0.7 S3 */
                } else if (d) {
                    (void)zdir_remove(d, z);
                }
                garb_elem(&g_garb, z);
                z = nx;
            }
        }
        zdir_tick_t *tk = NULL;
        if (d && zdir_tick_make(d, true, NULL, 0, NULL, 0, &tk)) zdir_tick_publish(d, tk);
        free(rv->tab);
        free(rv->adds);
        free(rv->removes);
        free(rv->sold);
        zdir_unref(rv->refd);
    }
    free(g_dbreg_views);
    g_dbreg_views = NULL;
    g_stored_pinned = 0;
    g_heap_loose = 0;                                      /* 0.7 store S5: what was kept about the zones of the registry goes with it */
    g_enext_n = 0;
    free(g_rec_told.t);
    memset(&g_rec_told, 0, sizeof(g_rec_told));
    free(g_rec_lost.w);
    memset(&g_rec_lost, 0, sizeof(g_rec_lost));
    g_fold.n = 0;
    g_fold.min_q = 0;
    dbreg_err_clear_all();
    g_dbreg_nviews = g_dbreg_capviews = g_dbreg_hint = 0;
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
}

/* fuzzers: free what dbreg_reset() put on the garbage list, without a snapshot publication (the server frees it when the snapshot it retires is drained, gc_retire_locked()).  A harness that
 * resets the registry per input and never publishes would keep every installed zone referenced from g_garb until the process ends (fuzz_db_stream: 1 KB per exec, out of memory after 45 minutes).
 * Not for a process that has readers of the snapshot: the elements may still be reachable from a snapshot they hold.  (Like dbreg_reset(), it has no test-only guard: the fuzz builds define none.) */
void dbreg_reset_drain(void) {
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    garb_free(&g_garb);
    g_garb_n = 0;
    atomic_store_explicit(&g_garb_force, false, memory_order_release);
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
}

zone_config_t *db_zone_config_new(const char *domain, zone_ext_shared_t *shared) {
    return db_zone_config_new_kind(domain, shared, 0);
}

/* kind: 0 primary (type master), 1 secondary (type slave: the masters and the key are in the settings), 2 catalog consumer (type
 * slave and catalog-zone, as a configured catalog zone; the members it lists are created by the catalog code) */
zone_config_t *db_zone_config_new_kind(const char *domain, zone_ext_shared_t *shared, int kind) {
    zone_config_t *c = calloc(1, sizeof(*c));
    if (!c) return NULL;
    c->domain = strdup(domain);
    c->type = strdup(kind == 0 ? "master" : "slave");
    c->is_catalog = kind == 2;
    c->db = ZONE_DB_YES;
    if (!c->domain || !c->type) {
        free_zone_config(c);
        return NULL;
    }
    /* what the allocator holds for the block and its two strings: what memory-limit counts for it (zone_entry_fixed_now()); the settings the zone shares are not in it */
    c->alloc_bytes = (uint32_t)(dns_alloc_size(c, sizeof(*c)) + dns_alloc_size(c->domain, strlen(c->domain) + 1) + dns_alloc_size(c->type, strlen(c->type) + 1));
    if (shared) {                                   /* interned settings: this zone holds one reference */
        c->ext = &zone_ext_shared_ref(shared)->ext;
        c->ext_shared = true;
        if (shared->ext.zone_tcp_mss > 0 || shared->ext.zone_tcp_window > 0 || shared->ext.zone_tcp_sndbuf > 0)
            atomic_store_explicit(&g_db_zone_tcp_opts, true, memory_order_relaxed);
    }
    return c;
}

static void free_zone_config_cb(void *p) {
    free_zone_config(p);
}

const zone_config_t *db_entry_swap_config(zone_db_entry_t *entry, const zone_config_t *cfg, uint64_t *epoch) {
    /* one writer per entry (the ingest thread working on the zone) */
    const zone_config_t *old = atomic_load_explicit(&entry->dbcfg, memory_order_relaxed);
    zone_rules_note(entry);
    *epoch = rcu_writer_publish(&entry->dbcfg, cfg);
    return old;
}

void db_entry_retire_config(zone_db_entry_t *entry, const zone_config_t *old, uint64_t epoch) {
    if (old && !zone_retire_object(entry, (void *)old, free_zone_config_cb, epoch))
        syslog(LOG_ERR, "[DB] zone '%s': out of memory retiring the previous settings; they are leaked", entry->domain);
}

void db_entry_set_config(zone_db_entry_t *entry, const zone_config_t *cfg) {
    uint64_t epoch;
    const zone_config_t *old = db_entry_swap_config(entry, cfg, &epoch);
    db_entry_retire_config(entry, old, epoch);
}

/* ---- settings received from the primary (B8t-2, Extended AXFR v3) ----
 * The writers are the transfer thread that applied a transfer, and the control thread (zone_rx_settings_refresh()); both hold
 * entry->writer_lock while they change rx_sh / rx_base / rx_gen / rx_note and publish rxcfg. */
/* the zone's own block, over which the received settings are laid; within a read section */
static const zone_config_t *rx_base_of(const zone_db_entry_t *entry, server_config_t *cfg) {
    if (entry->source == ZONE_SRC_DB) return atomic_load_explicit(&entry->dbcfg, memory_order_acquire);
    if (entry->source != ZONE_SRC_REPLICA) return find_zone_config_in_view(cfg, zone_vname(entry), entry->domain);
    const replicate_t *const r = zone_entry_replicate(cfg, entry);
    return r ? r->zone : NULL;
}

typedef struct {
    zone_db_entry_t *entry;          /* its writer_lock is held */
    const zone_config_t *base;
    rx_config_t *next;               /* NULL: none are in force */
    char *note;
} rx_next_t;
/* false: a replica keeps those that it has.  Its `replicate` is gone (*out: nothing), or there is no memory: it is never without them, because who may transfer the zone is in them.  The next tick tries
 * again; a first install fails (dns_repl_sub.c) */
static bool rx_make_locked(zone_db_entry_t *entry, server_config_t *cfg, rx_next_t *out) {
    const zone_x_t *const x = zone_xr(entry);
    const zone_config_t *base = rx_base_of(entry, cfg);
    rx_config_t *nc = NULL;
    char note[160];                  /* (0.7 B2: the note is kept in a block of its own, and only when there is one) */
    note[0] = '\0';
    *out = (rx_next_t){ .entry = entry };
    if (entry->source == ZONE_SRC_REPLICA && !base && rx_slot_get(&x->rxcfg)) return false;
    if (x->rx_sh && !(base && zext(base)->primary_settings_off)) {
        zone_ext_t rx = x->rx_sh->ext;                       /* (read only: what it points to belongs to rx_sh) */
        static char none[] = "none", *const nobody[] = { none };
        if (entry->source == ZONE_SRC_REPLICA && !base) {    /* a stored copy whose `replicate` is gone, or one that went while the first version was installed: nobody knows what its allow-transfer said, so nobody may transfer the zone */
            rx.allow_transfer = (char **)(uintptr_t)nobody;
            rx.allow_transfer_count = 1;
            rx.tsig_keys_count = 0;
        }
        nc = rx_config_new(zone_config_with_received_in_view(entry->domain, zone_vname(entry), base, &rx, cfg, note, sizeof(note)));
        if (!nc && entry->source == ZONE_SRC_REPLICA) return false;
        if (!nc) syslog(LOG_ERR, "[AXFR] zone '%s': out of memory applying the settings received from the primary; they are not in force", entry->domain);
    }
    *out = (rx_next_t){ entry, base, nc, note[0] ? strdup(note) : NULL };
    return true;
}
/* They are in rxcfg in place of `old` since `epoch` */
static void rx_made_locked(rx_next_t *r, rx_config_t *old, uint64_t gen, uint64_t epoch) {
    zone_x_t *const x = zone_x(r->entry);
    free(x->rx_note);
    x->rx_note = r->note;
    x->rx_base = r->base;
    x->rx_gen = gen;
    if (old && !zone_retire_object(r->entry, &old->c, free_zone_config_cb, epoch))
        syslog(LOG_ERR, "[AXFR] zone '%s': out of memory retiring the previous received settings; they are leaked", r->entry->domain);
}
static void rx_merge_locked(zone_db_entry_t *entry, server_config_t *cfg) {
    zone_x_t *x = zone_x_need(entry);
    if (!x) return;
    rx_next_t r;
    if (!rx_make_locked(entry, cfg, &r)) {
        if (rx_base_of(entry, cfg)) return;      /* (no memory) */
        x->rx_base = NULL;
        x->rx_gen = cfg->generation;
        return;
    }
    rx_config_t *const old = rx_slot_get(&x->rxcfg);
    rx_slot_set(&x->rxcfg, r.next);
    rx_made_locked(&r, old, cfg->generation, old ? rcu_writer_advance_epoch() : 0);
}

zone_ext_shared_t *zone_rx_settings_parse_ex(const char *text, size_t len, char *err, size_t errlen) {
    if (err && errlen) err[0] = '\0';
    if (!text || len == 0) return NULL;
    zone_ext_shared_t *sh = db_settings_parse(text, len, err, errlen);
    if (!sh) return NULL;
    sh->ext.db_acl_ceiling = false;      /* the ceiling is a rule for the settings of the secondary's own database zones */
    /* 0.7 P4 (secondary store R1): the key of the text as the zone store keeps it (dns_xfr_state.h); no memory, or a text longer than a SETTINGS record: no key, the text is not
     * kept and a restart asks for the whole zone (R2) */
    const size_t kl = xfr_rx_key_len(len);
    char *key = len <= XFR_RX_TEXT_MAX ? malloc(kl) : NULL;
    if (key && xfr_rx_key_make(text, len, key, kl) == kl) {
        sh->key = key;
        sh->key_len = kl;
    } else {
        free(key);
    }
    return sh;
}

zone_ext_shared_t *zone_rx_settings_parse(const char *zone, const char *text, size_t len) {
    char err[200];
    zone_ext_shared_t *sh = zone_rx_settings_parse_ex(text, len, err, sizeof(err));
    if (!sh && text && len > 0)
        syslog(LOG_WARNING, "[AXFR] zone '%s': the settings received from the primary are not accepted (%s); the zone keeps its own settings",
               zone, err);
    return sh;
}

zone_ext_shared_t *zone_rx_settings_apply_locked(zone_db_entry_t *entry, zone_ext_shared_t *sh) {
    zone_x_t *x = zone_x_need(entry);
    if (!x) return sh;                        /* (no memory: the settings are not kept; the caller gives them back) */
    zone_ext_shared_t *old = x->rx_sh;
    zone_rules_note(entry);
    x->rx_sh = sh;
    atomic_store_explicit(&entry->rx_present, sh != NULL, memory_order_relaxed);
    rcu_aux_read_lock();
    server_config_t *cfg = acquire_config_snapshot();
    if (cfg) {
        rx_merge_locked(entry, cfg);
        release_config_snapshot(cfg);
    }
    rcu_aux_read_unlock();
    if (sh && x->rx_note && x->rx_note[0])
        syslog(LOG_WARNING, "[AXFR] zone '%s': settings received from the primary: %s", entry->domain, x->rx_note);
    return old;
}

void zone_rx_settings_refresh(zone_db_entry_t *entry, server_config_t *cfg) {
    if (!cfg || !atomic_load_explicit(&entry->rx_present, memory_order_relaxed)) return;
    if (pthread_mutex_trylock(&entry->writer_lock) != 0) return;      /* a transfer is installing: next tick */
    zone_x_t *x = zone_x(entry);
    if (!x || !x->rx_sh) {
        pthread_mutex_unlock(&entry->writer_lock);
        return;
    }
    rcu_aux_read_lock();
    const zone_config_t *base = rx_base_of(entry, cfg);
    if (x->rx_gen != cfg->generation || x->rx_base != base) rx_merge_locked(entry, cfg);
    rcu_aux_read_unlock();
    pthread_mutex_unlock(&entry->writer_lock);
}

bool zone_rx_settings_status(zone_db_entry_t *entry, char *note, size_t cap) {
    const zone_x_t *x = zone_xr(entry);
    bool on = zone_rx_on(entry);
    if (note && cap) {
        note[0] = '\0';
        if (on && pthread_mutex_trylock(&entry->writer_lock) == 0) {
            snprintf(note, cap, "%s", x->rx_note ? x->rx_note : "");
            pthread_mutex_unlock(&entry->writer_lock);
        }
    }
    return on;
}

/* ---- interned settings of DB zones (B7a, beta design 4.2) ----
 * Zones whose settings text (profile name + profile text + zone text) is the same share one parsed zone_ext_t.  The table
 * is a writer-side structure under g_zone_db_rebuild_lock (the ingest thread and its builders; queries never touch it).
 * It holds one reference of every object; an object nobody else holds (refs == 1) is dropped when the table has grown by
 * half since the last sweep.  A zone's reference is released when its zone_config_t is freed (the S2 retire stack for a
 * replaced block, the entry's free for the last one), so an object lives until the last reader has left. */
_Atomic bool g_db_zone_tcp_opts;

static zone_ext_shared_t **g_dbset_tab;
static size_t g_dbset_nb, g_dbset_count, g_dbset_sweep_at = 256;

uint64_t db_settings_hash(const char *key, size_t len) {
    uint64_t h = 1469598103934665603ULL;           /* FNV-1a, 64 bit */
    for (size_t i = 0; i < len; i++) {
        h ^= (uint8_t)key[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static zone_ext_shared_t *dbset_find_locked(uint64_t hash, const char *key, size_t len) {
    if (!g_dbset_nb) return NULL;
    for (zone_ext_shared_t *s = g_dbset_tab[hash & (g_dbset_nb - 1)]; s; s = s->next)
        if (s->hash == hash && s->key_len == len && memcmp(s->key, key, len) == 0) return s;
    return NULL;
}

zone_ext_shared_t *db_settings_find(const char *key, size_t len) {
    uint64_t h = db_settings_hash(key, len);
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    zone_ext_shared_t *s = dbset_find_locked(h, key, len);
    if (s) zone_ext_shared_ref(s);
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return s;
}

static void dbset_sweep_locked(void) {
    size_t kept = 0;
    for (size_t b = 0; b < g_dbset_nb; b++) {
        zone_ext_shared_t **pp = &g_dbset_tab[b];
        while (*pp) {
            zone_ext_shared_t *s = *pp;
            if (atomic_load_explicit(&s->refs, memory_order_acquire) == 1) {       /* only the table holds it */
                *pp = s->next;
                zone_ext_shared_unref(s);
            } else {
                kept++;
                pp = &s->next;
            }
        }
    }
    g_dbset_count = kept;
    g_dbset_sweep_at = kept * 2 > 256 ? kept * 2 : 256;
}

zone_ext_shared_t *db_settings_intern(zone_ext_shared_t *fresh) {
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    zone_ext_shared_t *s = dbset_find_locked(fresh->hash, fresh->key, fresh->key_len);
    if (s) {                                        /* another thread was first: use its object */
        zone_ext_shared_ref(s);
        pthread_mutex_unlock(&g_zone_db_rebuild_lock);
        zone_ext_shared_unref(fresh);
        return s;
    }
    if (g_dbset_count >= g_dbset_sweep_at) dbset_sweep_locked();
    if (g_dbset_count >= g_dbset_nb) {
        size_t nnb = g_dbset_nb ? g_dbset_nb * 2 : 256;
        zone_ext_shared_t **nt = calloc(nnb, sizeof(*nt));
        if (nt) {
            for (size_t b = 0; b < g_dbset_nb; b++) {
                zone_ext_shared_t *p = g_dbset_tab[b];
                while (p) {
                    zone_ext_shared_t *nx = p->next;
                    p->next = nt[p->hash & (nnb - 1)];
                    nt[p->hash & (nnb - 1)] = p;
                    p = nx;
                }
            }
            free(g_dbset_tab);
            g_dbset_tab = nt;
            g_dbset_nb = nnb;
        }
    }
    fresh->ext.num = zone_ext_number();             /* (nobody else has it yet) */
    if (g_dbset_nb) {                               /* (out of memory growing: the object is simply not shared) */
        zone_ext_shared_ref(fresh);                 /* the table's reference */
        fresh->next = g_dbset_tab[fresh->hash & (g_dbset_nb - 1)];
        g_dbset_tab[fresh->hash & (g_dbset_nb - 1)] = fresh;
        g_dbset_count++;
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return fresh;
}

size_t db_settings_count(void) {
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    size_t n = g_dbset_count;
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    return n;
}

void db_settings_reset(void) {                      /* unit tests: drop the table's references */
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    for (size_t b = 0; b < g_dbset_nb; b++) {
        zone_ext_shared_t *s = g_dbset_tab[b];
        while (s) {
            zone_ext_shared_t *nx = s->next;
            zone_ext_shared_unref(s);
            s = nx;
        }
    }
    free(g_dbset_tab);
    g_dbset_tab = NULL;
    g_dbset_nb = g_dbset_count = 0;
    g_dbset_sweep_at = 256;
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
}

/* Did the last full-configuration rebuild change the entry set of a view (zones added, removed or recreated)?  The
 * glue of dependents is then looked at again (rebuild_zone_db_from_config_ext()); a reload that reused every view did
 * not, and publications set g_glue_dirty by themselves. */
static _Atomic bool g_rebuild_sets_changed = true;       /* (written under the lock of the rebuilds, read after it) */

/* The reload fast path (zone-change latency): can the view of the new configuration take over the old view as it is?
 * Yes when every zone { } of the view is an entry of the old view of the same name and kind that is neither a DB zone
 * nor a catalog member, their number is the old view's number of such entries (so none was removed), and no catalog
 * zone stopped being one (its members would have to go).  Then nothing hides or uncovers a DB zone (D-PRIO: a zone { }
 * shadows a DB zone of its name, a catalog member hides one as well), every catalog member stays valid, and the entries,
 * the hash tables and the tick list of the old view are what the new view would be built to.  A reload at 1,000,000 DB
 * zones used to walk them four times (the registry, the ixfr depth, both hash tables, the glue): 2.3 s; this is 30 ms. */
static bool view_reusable(const server_config_t *cfg, const view_config_t *v, view_snapshot_t *old_view, zone_db_snapshot_t *old_snap) {
    if (!old_view || !old_view->dir || old_view->db_none != v->database_none) return false;
    size_t n = 0;
    for (zone_config_t *z = v->zones; z; z = z->next, n++) {
        zdir_elem_t *oe = z->domain ? zdir_find_exact(old_view, z->domain) : NULL;
        zone_db_entry_t *old = zdir_entry(oe);
        /* (an entry shared from another view is not this zone { }'s: the name was an in-view zone before) */
        if (!old || !view_owns_elem(oe) || old->source == ZONE_SRC_DB || old->source == ZONE_SRC_REPLICA || old->is_catalog_member ||
            old->kind != zone_kind_from_type(z->type)) return false;
        if ((zone_xr(old)->catalog_member_count > 0 || atomic_load_explicit(&zone_xr(old)->catalog_made, memory_order_relaxed) != 0) && !z->is_catalog) return false;
    }
    if (n != zdir_count_static(old_view)) return false;
    if (old_view->dir->replicas) {         /* (0.8 B3: a zone of a feed that the view does not take any more can have to go) */
        zdir_iter_t it;
        zdir_iter_init(&it, old_view);
        for (zdir_elem_t *el; (el = zdir_iter_next(&it));) {
            const zone_db_entry_t *const e = zdir_entry(el);
            if (entry_is_replica(e) && view_owns_elem(el) && !zone_entry_replicate(cfg, e)) return false;
        }
    }
    /* the zones shared with earlier views (zone { in-view }) must be the same entries of the same owner views, and no other */
    size_t ns = 0;
    for (zone_config_t *s = v->in_view_zones; s; s = s->next) {
        const zone_inview_t *iv = s->ext->iv;
        if (iv->db_target) continue;               /* (names in the view's ivdb, rebuilt for every snapshot: snapshot_build_ivdb()) */
        ns++;
        zdir_elem_t *oe = zdir_find_exact(old_view, s->domain);
        zone_db_entry_t *old = zdir_entry(oe);
        if (!old || view_owns_elem(oe) || strcasecmp(zone_vname(old), iv->view) != 0) return false;
        if (find_zone_exact_in_view(snapshot_find_view(old_snap, iv->view), s->domain) != old) return false;
    }
    if (ns != zdir_count_shared(old_view)) return false;
    /* the names shared from the database of another view (D1a phase 2) must be the same, from the same views: a new one hides a zone of the view's own source (D-PRIO), which only a
     * rebuild of the registry's index sees */
    size_t nd = 0;
    for (zone_config_t *s = v->in_view_zones; s; s = s->next) {
        const zone_inview_t *iv = s->ext->iv;
        if (!iv->db_target) continue;
        nd++;
        const char *own = zdir_ivdb_owner(old_view, s->domain);
        if (!own || strcasecmp(own, iv->view) != 0) return false;
    }
    return nd == old_view->ivdb_n;
}

static bool snapshot_views_reusable(zone_db_snapshot_t *old_snap, server_config_t *cfg) {
    if (g_dbreg_force_full || !old_snap || !old_snap->views) return false;
    for (view_config_t *v = cfg->views; v; v = v->next) {
        if (!v->name || !view_reusable(cfg, v, snapshot_find_view(old_snap, v->name), old_snap)) return false;
    }
    return true;
}

/* The settings of a replica can be those of a zone { } that is gone.  Its allow-query holds in a configuration that has no such statement too, so the query path has to look at them: said before the snapshot is published */
static void replica_acl_note(server_config_t *cfg, const zone_db_entry_t *e) {
    const zone_ext_t *const x = zext(rx_config_for(rx_slot_get(&zone_xr(e)->rxcfg), NULL));
    if (x->acl.query || x->acl.query_on) atomic_store_explicit(&cfg->acl_query_active, true, memory_order_relaxed);
}

/* The view as a copy of the old view (view_reusable() holds): the directory is shared with the old snapshot (O(1): nothing is copied or
 * hashed), the match-clients come from the new configuration.  The ixfr-history depth follows the new configuration: for the zone { }
 * blocks always (cheap), for every entry when options { ixfr-history } changed.  false: out of memory (free_zone_db_snapshot()
 * releases what was allocated). */
static bool view_copy_from_old(zone_db_snapshot_t *snap, view_snapshot_t *vs, const view_config_t *v, const view_snapshot_t *ov, server_config_t *cfg,
                               bool depth_all) {
    vs->name = strdup(v->name ? v->name : "");
    if (!vs->name || !view_set_match_lists(snap, vs, v->match_clients, v->match_clients_count, v->acl.match, v->acl.match_dst)) return false;
    vs->db_none = v->database_none;
    vs->rrl_scope = rrl_view_scope(v->name);
    zdir_ref(ov->dir);
    vs->dir = ov->dir;
    refused_link_locked(vs);
    burst_yield_t by = BURST_YIELD_INIT;
    rcu_aux_read_lock();       /* B7a: a DB zone's settings block can be replaced (and freed after a grace period) meanwhile */
    if (ov->dir->replicas) {   /* (0.8 B3: as replicas_carry() does for them) */
        zdir_iter_t it;
        zdir_iter_init(&it, vs);
        for (zdir_elem_t *el; (el = zdir_iter_next(&it));) {
            burst_yield(&by);
            if (entry_is_replica(zdir_entry(el))) replica_acl_note(cfg, zdir_entry(el));
        }
    }
    for (zone_config_t *z = v->zones; z; z = z->next) {                 /* as the full rebuild sets it for a reused entry */
        zone_db_entry_t *e = find_zone_exact_in_view(vs, z->domain);
        if (e) ixfr_history_set_depth(e, ixfr_history_effective(cfg, z));
    }
    if (depth_all) {                                                    /* options { ixfr-history } changed: the DB zones and members too */
        zdir_iter_t it;
        zdir_iter_init(&it, vs);
        for (zdir_elem_t *el; (el = zdir_iter_next(&it));) {
            zone_db_entry_t *e = zdir_entry(el);
            if (!e) continue;
            burst_yield(&by);
            if (e->source == ZONE_SRC_DB) ixfr_history_set_depth(e, ixfr_history_effective(cfg, zone_entry_config(cfg, e)));
            else if (e->is_catalog_member) ixfr_history_set_depth(e, ixfr_history_effective(cfg, NULL));
        }
    }
    rcu_aux_read_unlock();
    return true;
}

/* D1a phase 2 (design 9): the stubs zone "x" { in-view "v1"; } whose x is not a zone { } block of v1 (zone_inview_t.db_target).  The view's directory gets no element
 * for them: the names go to the view's ivdb and the lookup goes on in the directory of v1 of the same snapshot (zdir_find_exact(), zdir_find_suffix()).  false: out
 * of memory. */
static bool snapshot_build_ivdb(zone_db_snapshot_t *snap, const server_config_t *cfg) {
    for (const view_config_t *cv = cfg->views; cv; cv = cv->next) {
        if (!cv->in_view_zones || !cv->name) continue;
        view_snapshot_t *vs = snapshot_find_view(snap, cv->name);
        if (!vs) continue;
        size_t n = 0;
        for (const zone_config_t *s = cv->in_view_zones; s; s = s->next)
            if (s->ext->iv->db_target) n++;
        if (n == 0) continue;
        view_ivdb_free(vs);
        if (!view_ivdb_alloc(vs, n)) return false;
        for (const zone_config_t *s = cv->in_view_zones; s; s = s->next) {
            if (!s->ext->iv->db_target) continue;
            const view_snapshot_t *src = snapshot_find_view(snap, s->ext->iv->view);
            if (src && src != vs && !view_ivdb_add(vs, s->domain, src)) return false;
        }
    }
    return true;
}

/* The zones view cv shares with earlier views (zone { in-view "owner"; }, BIND bin/named/server.c configure_zone() dns_view_addzone()): the entry of
 * the owner view is put into vs as well, in an element of its own that holds a reference of the entry (the directory releases one per view it is
 * in).  entry->view_name stays the owner's, so zone_entry_config() finds the owner's zone { }.  Called after the owner's directory is built.  A zone
 * whose owner entry does not exist (it could not be allocated) is left out.  false: out of memory. */
static bool view_append_shared(zone_db_snapshot_t *snap, view_snapshot_t *vs, const view_config_t *cv) {
    size_t ns = 0;
    for (const zone_config_t *s = cv->in_view_zones; s; s = s->next) ns += s->ext->iv->db_target ? 0 : 1;      /* (a stub of a zone of the database has no element: snapshot_build_ivdb()) */
    if (!zdir_reserve(vs->dir, ns)) return false;
    int64_t order = (int64_t)atomic_load_explicit(&vs->dir->live, memory_order_relaxed);
    for (const zone_config_t *s = cv->in_view_zones; s; s = s->next) {
        if (s->ext->iv->db_target) continue;
        view_snapshot_t *tvs = snapshot_find_view(snap, s->ext->iv->view);
        zone_db_entry_t *e = tvs ? find_zone_exact_in_view(tvs, s->domain) : NULL;
        if (!e) {
            if (tvs && zdir_find_exact(tvs, s->domain))        /* a database zone whose data is out of memory has no entry to share (in-view phase 2, design 12-9) */
                syslog(LOG_ERR, "[Core] zone '%s' of view '%s' is shared from view '%s', where it is a database zone whose data is out of memory (memory-limit); "
                                "it is not served in this view (sharing such a zone is not supported yet)", s->domain, vs->name, s->ext->iv->view);
            else
                syslog(LOG_ERR, "[Core] zone '%s' of view '%s' is shared from view '%s', which has no such zone entry; it is not served in this view",
                       s->domain, vs->name, s->ext->iv->view);
            continue;
        }
        atomic_fetch_add_explicit(&e->snapshot_refs, 1, memory_order_release);
        zdir_elem_t *se = zdir_elem_new_owned(e, ZDIR_K_SHARED, order++);
        if (!se) {
            atomic_fetch_sub_explicit(&e->snapshot_refs, 1, memory_order_release);   /* (the owner's reference keeps it) */
            return false;
        }
        zdir_elem_t *old = zdir_insert(vs->dir, se);
        if (old && (old->kind & ZDIR_K_OWNED)) zdir_elem_release(old);     /* (not published yet: nobody else has it) */
    }
    return true;
}

/* the tick list of a directory that was just built (nobody reads it yet).  false: out of memory */
static bool zdir_tick_init(zdir_t *d) {
    zdir_tick_t *tk = NULL;
    if (!zdir_tick_make(d, true, NULL, 0, NULL, 0, &tk)) return false;
    atomic_store_explicit(&d->tick, tk, memory_order_release);
    return true;
}

/* ---- the changes a catalog delta makes besides the directory: recorded while the delta is planned, put in force when nothing can fail any
 * more (an out-of-memory in the plan leaves the DB registry, the members' owners and groups and the CoO intentions as they were) ---- */
enum { CAT_OP_GROUPS, CAT_OP_BOOKKEEP, CAT_OP_OWNER };
typedef struct {
    int kind;
    zone_db_entry_t *entry;     /* GROUPS, OWNER: the member's entry; BOOKKEEP: the entry of the catalog the member leaves */
    catalog_member_id_t m;      /* GROUPS: the member with its new groups (the strings stay with the member list); BOOKKEEP: m.unique_id, m.domain */
    char *owner;                /* OWNER: the new owning catalog (malloc, taken over when applied) */
    bool log;                   /* GROUPS: say so in the log (a change of the groups alone) */
} cat_op_t;
typedef struct {
    cat_op_t *v;
    size_t n, cap;
    bool oom;
} cat_ops_t;

static cat_op_t *cat_op_add(cat_ops_t *o, int kind, zone_db_entry_t *entry) {
    if (o->n == o->cap) {
        size_t nc = o->cap ? o->cap * 2 : 8;
        cat_op_t *nv = realloc(o->v, nc * sizeof(*nv));
        if (!nv) {
            o->oom = true;
            return NULL;
        }
        o->v = nv;
        o->cap = nc;
    }
    cat_op_t *op = &o->v[o->n++];
    memset(op, 0, sizeof(*op));
    op->kind = kind;
    op->entry = entry;
    return op;
}

static void cat_ops_free(cat_ops_t *o) {
    for (size_t i = 0; i < o->n; i++) free(o->v[i].owner);
    free(o->v);
    memset(o, 0, sizeof(*o));
}

static void cat_ops_apply(cat_ops_t *o) {
    for (size_t i = 0; i < o->n; i++) {
        cat_op_t *op = &o->v[i];
        switch (op->kind) {
        case CAT_OP_GROUPS:
            catalog_entry_set_groups(op->entry, &op->m);
            if (op->log)
                syslog(LOG_INFO, "[Catalog] Updated group property of member '%s' (unique-id: %s)", op->entry->domain, op->m.unique_id);
            break;
        case CAT_OP_BOOKKEEP:
            remove_member_from_catalog_bookkeeping(op->entry, op->m.unique_id, op->m.domain);
            break;
        default: {  /* CAT_OP_OWNER */
            zone_x_t *ox = zone_x_need(op->entry);
            if (ox) {
                free(ox->owning_catalog_domain);
                ox->owning_catalog_domain = op->owner;
            } else {
                free(op->owner);
            }
            op->owner = NULL;
            break;
        }
        }
    }
}

/* The CoO intentions of the catalog `catalog` ($OLDCATZ): the earlier ones are dropped and `add` (n of them) put in */
static void cat_coo_apply(const char *catalog, const pending_coo_t *add, size_t n) {
    int p = 0;
    while (p < g_pending_coo_count) {
        if (strcasecmp(g_pending_coo[p].old_catalog, catalog) == 0) {
            if (p < g_pending_coo_count - 1) g_pending_coo[p] = g_pending_coo[g_pending_coo_count - 1];
            g_pending_coo_count--;
        } else {
            p++;
        }
    }
    for (size_t i = 0; i < n; i++) {
        if (g_pending_coo_count >= g_pending_coo_capacity) {
            size_t old_cap = g_pending_coo_capacity;
            size_t new_cap = old_cap == 0 ? 16 : old_cap * 2;
            pending_coo_t *tmp = realloc(g_pending_coo, new_cap * sizeof(pending_coo_t));
            if (!tmp) {
                syslog(LOG_ERR, "[Catalog] Failed to allocate memory for g_pending_coo (domain=%s); skipping CoO tracking for this member", add[i].domain);
                continue;
            }
            g_pending_coo = tmp;
            g_pending_coo_capacity = new_cap;
            memset(&g_pending_coo[old_cap], 0, (new_cap - old_cap) * sizeof(pending_coo_t));
        }
        g_pending_coo[g_pending_coo_count++] = add[i];
    }
}

/* The entry that a zone { } of a full configuration goes on with: the one the view has, if it is the view's own and nothing that is decided when an entry is made has changed (NULL: a new one is needed) */
static zone_db_entry_t *static_entry_to_keep(const zone_config_t *z, zdir_elem_t *old_el) {
    zone_db_entry_t *old = zdir_entry(old_el);
    if (!old || !view_owns_elem(old_el)) return NULL;         /* (it was a zone shared from another view (zone { in-view }): this one is new) */
    return old->kind == zone_kind_from_type(z->type) && !old->is_catalog_member && old->source != ZONE_SRC_DB && old->source != ZONE_SRC_REPLICA ? old : NULL;
}

/* 0.8 B3: the replicas of the old view go into the new directory (a rebuild), in which the zones of the configuration and the members of catalogs are already: they stay, except those whose name the
 * configuration or the database has now, and those of a view that takes no feed any more.  false: no memory; nothing is left out for that */
static bool replicas_carry(view_snapshot_t *vs, view_snapshot_t *old_view, const view_config_t *v, server_config_t *cfg, int64_t *order) {
    if (!old_view || !old_view->dir || !old_view->dir->replicas) return true;
    if (atomic_load(&g_catalog_skipped) != 0) atomic_store_explicit(&g_catalog_recheck, true, memory_order_release);      /* (a catalog may list the name of one that goes) */
    if (!v->replicates) return true;
    zdir_iter_t it;
    zdir_iter_init(&it, old_view);
    for (zdir_elem_t *oel; (oel = zdir_iter_next(&it));) {
        zone_db_entry_t *const e = zdir_entry(oel);
        if (!entry_is_replica(e) || !view_owns_elem(oel)) continue;
        const int own = dbreg_own_zone(vs->name, e->domain, true);
        if (view_cfg_has(v, e->domain) || zdir_lookup(vs->dir, e->domain) || own == DBREG_OWN_READY || (own == DBREG_OWN_KNOWN && !replica_answers(e))) continue;
        const replicate_t *const r = zone_entry_replicate(cfg, e);
        if (!zdir_reserve(vs->dir, 1)) return false;
        atomic_fetch_add_explicit(&e->snapshot_refs, 1, memory_order_release);
        zdir_elem_t *const el = zdir_elem_new_owned(e, 0, (*order)++);
        if (!el) {
            zone_entry_unref(e);
            return false;
        }
        ixfr_history_set_depth(e, ixfr_history_effective(cfg, r ? r->zone : NULL));
        replica_acl_note(cfg, e);
        (void)zdir_insert(vs->dir, el);
        vs->dir->replicas = true;
    }
    return true;
}

/* ---- 0.8 B3: zones { } that go, in a view that takes feeds: they are held over until the feeds have said whether they have them ---- */

/* what a version of such a zone borrows: the image is that of the entry before */
typedef struct {
    zone_db_entry_t *entry;                          /* a reference: free_zone_db_entry() frees the version that is served without a look at its xfr_refs */
    zone_version_t *ver;                             /* one of its xfr_refs: a transfer that ends now can still replace it in the old entry */
} borrowed_t;
static void borrowed_free(void *ref) {
    borrowed_t *const b = ref;
    atomic_fetch_sub_explicit(&b->ver->xfr_refs, 1, memory_order_acq_rel);
    zone_entry_unref(b->entry);
    free(b);
}

/* The settings that the zone had, as a copy, for as long as no version of a feed has come: who may ask for it and transfer it stays as it was.  It is a secondary now, whatever it was */
static zone_config_t *held_over_config(const zone_db_entry_t *old, server_config_t *old_cfg, const server_config_t *cfg) {
    zone_config_t *const c = zone_config_with_received_in_view(old->domain, zone_vname(old), zone_entry_config(old_cfg, old), NULL, cfg, NULL, 0);
    char *const type = c ? strdup("slave") : NULL;
    if (!type) {
        free_zone_config(c);
        return NULL;
    }
    free(c->type);
    free(c->file);
    c->type = type;
    c->file = NULL;
    c->is_catalog = false;
    return c;
}

/* 1: *out is the new entry; 0: the zone has no data; -1: no memory */
static int held_over_new(const server_config_t *cfg, server_config_t *old_cfg, zone_db_entry_t *old, zone_db_entry_t **out) {
    borrowed_t *const b = calloc(1, sizeof(*b));
    zone_image_soa_t n;
    xfr_eff_t eff;
    rcu_aux_read_lock();
    zone_version_t *const v = atomic_load_explicit(&old->rcu.active, memory_order_acquire);
    const uint32_t soa = v && v->image && v->image->n_rrs > 0 ? zone_image_apex_soa(v->image) : ZONE_IMAGE_NONE;
    const bool data = soa != ZONE_IMAGE_NONE && zone_image_soa(v->image, soa, NULL, 0, NULL, 0, &n) == 0;
    if (data && b) atomic_fetch_add_explicit(&v->xfr_refs, 1, memory_order_acq_rel);
    rx_config_t *const own = data && b ? rx_config_new(held_over_config(old, old_cfg, cfg)) : NULL;
    rcu_aux_read_unlock();
    if (!data || !b) {
        free(b);
        return data ? -1 : 0;
    }
    atomic_fetch_add_explicit(&old->snapshot_refs, 1, memory_order_relaxed);
    *b = (borrowed_t){ old, v };
    zone_db_entry_t *const e = own ? replica_entry_new(cfg, zone_vname(old), old->domain, NULL) : NULL;
    zone_version_t *const ver = e ? zone_version_new_ext(v->image, 0, borrowed_free, b) : NULL;      /* (the octets are counted at the old entry) */
    if (!ver) {
        free_zone_db_entry(e);
        rx_config_free(own);
        borrowed_free(b);
        return -1;
    }
    uint32_t refresh, retry, expire;
    xfr_opts_effective(cfg, NULL, zone_vname(old), &eff);
    xfr_clamp_timers(&eff, n.refresh, n.retry, n.expire, &refresh, &retry, &expire);
    rx_slot_set(&zone_x(e)->rxcfg, own);
    atomic_store_explicit(&e->rx_present, true, memory_order_release);
    atomic_store_explicit(&e->serial, n.serial, memory_order_relaxed);
    atomic_store_explicit(&e->refresh, refresh, memory_order_relaxed);
    atomic_store_explicit(&e->retry, retry, memory_order_relaxed);
    atomic_store_explicit(&e->expire, expire, memory_order_relaxed);
    atomic_store_explicit(&e->last_successful_transfer, old->is_secondary ? atomic_load_explicit(&old->last_successful_transfer, memory_order_relaxed) : time(NULL), memory_order_release);
    atomic_store_explicit(&e->expire_at, old->is_secondary ? atomic_load_explicit(&old->expire_at, memory_order_relaxed) : 0, memory_order_release);
    e->xfr_origin = XFR_ORIGIN_XFR;
    (void)pthread_mutex_trylock(&e->writer_lock);      /* (nobody knows this entry yet, so it is free.  A reload takes the locks of zones first and the one that is held here after them: this is no exception, and it is seen that it is none) */
    zone_install_version(e, ver, NULL, false);
    pthread_mutex_unlock(&e->writer_lock);
    *out = e;
    return 1;
}

/* The zones { } of the old view that the new configuration does not have any more, and that nothing else has.  false: no memory */
static bool zones_hold_over(view_snapshot_t *vs, zone_db_snapshot_t *old_snap, view_snapshot_t *old_view, const view_config_t *v, server_config_t *cfg, int64_t *order) {
    if (!v->replicates || !old_view) return true;
    server_config_t *const old_cfg = (server_config_t *)(uintptr_t)old_snap->built_cfg;      /* (it is there: a configuration is not written over before the one after the next.  Not after a rebuild that failed: then its settings are gone, and
                                                                * a zone without them would be open to more than before) */
    if (!old_cfg || old_cfg == cfg || old_cfg->generation != old_snap->built_gen) return true;
    zdir_iter_t it;
    zdir_iter_init(&it, old_view);
    for (zdir_elem_t *oel; (oel = zdir_iter_next(&it));) {
        zone_db_entry_t *const old = zdir_entry(oel);
        zone_db_entry_t *e = NULL;
        if (!(oel->kind & ZDIR_K_STATIC) || !old || !view_owns_elem(oel) || view_cfg_has(v, old->domain) || zdir_lookup(vs->dir, old->domain) ||
            dbreg_own_zone(vs->name, old->domain, true) == DBREG_OWN_READY) continue;
        const int r = held_over_new(cfg, old_cfg, old, &e);
        if (r == 0) continue;
        zdir_elem_t *const el = r > 0 && zdir_reserve(vs->dir, 1) ? zdir_elem_new_owned(e, 0, (*order)++) : NULL;
        if (!el) {
            free_zone_db_entry(e);
            return false;
        }
        replica_acl_note(cfg, e);
        (void)zdir_insert(vs->dir, el);
        vs->dir->replicas = true;
    }
    return true;
}

static zone_db_entry_t *static_entry_new(const server_config_t *cfg, const view_config_t *v, zone_config_t *z) {
    zone_db_entry_t *entry = create_new_zone_entry(z->domain, v->name);
    if (!entry) return NULL;
    ixfr_history_set_depth(entry, ixfr_history_effective(cfg, z));
    entry->kind = zone_kind_from_type(z->type);
    entry->is_secondary = (entry->kind == ZONE_KIND_SECONDARY);
    if (entry->is_secondary) zone_restore_pending_mark(entry);    /* 0.7: its stored copy is looked at before the first refresh (4.1) */
    return entry;
}

/* The new zones of a configuration whose files are read before the rebuild takes the registry lock: a big file takes seconds, and the ingest thread and the attach of the zones that are not in memory wait for the
 * lock.  In the order of the configuration; nobody else knows the entries.  The rebuild decides again with the lock held: what it has no use for is freed, what is missing it reads itself. */
typedef struct {
    zone_config_t *z;
    const view_config_t *v;
    zone_db_entry_t *entry;
} new_zone_t;
typedef struct {
    new_zone_t *a;
    size_t n, cap, next;
    zone_file_read_t *gate;                                   /* the zones that stay and get other data: see below */
    size_t ngate, capgate;
    config_in_force_t in_force;                               /* NULL: the configuration is in force already */
    server_config_t *before;                                  /* the one that is in force until then */
    rx_next_t *rx;                                            /* the zones with settings from their primary: those for the new configuration */
    size_t nrx, caprx;
} new_zones_t;

#ifdef KARIDNS_UNIT_TEST
void (*_Atomic snapshot_test_zone_read_hook)(const char *zone);       /* (a new zone's file is about to be read before the rebuild) */
void (*_Atomic snapshot_test_zones_read_hook)(void);                  /* (they are read, the rebuild comes) */
#endif

static void new_zones_read(const server_config_t *cfg, new_zones_t *nz) {
    zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
    if (!snap) return;                                        /* (the start: nobody waits for the lock) */
    for (view_config_t *v = cfg->views; v; v = v->next) {
        const view_snapshot_t *vs = v->name ? snapshot_find_view(snap, v->name) : NULL;
        for (zone_config_t *z = v->zones; z; z = z->next) {
            if (!z->file || !z->domain) continue;
            rcu_aux_read_lock();
            const bool keep = vs && static_entry_to_keep(z, zdir_find_exact(vs, z->domain)) != NULL;
            rcu_aux_read_unlock();
            if (keep) continue;
            if (nz->n == nz->cap) {
                const size_t nc = nz->cap ? nz->cap * 2 : 16;
                new_zone_t *na = realloc(nz->a, nc * sizeof(*na));
                if (!na) goto listed;                         /* (no memory: the rebuild reads the rest) */
                nz->a = na;
                nz->cap = nc;
            }
            nz->a[nz->n++] = (new_zone_t){ z, v, NULL };
        }
    }
listed:
    release_zone_snapshot(snap);                              /* (not held while the files are read) */
    for (size_t i = 0; i < nz->n; i++) {
#ifdef KARIDNS_UNIT_TEST
        void (*h)(const char *) = atomic_load_explicit(&snapshot_test_zone_read_hook, memory_order_acquire);
        if (h) h(nz->a[i].z->domain);
#endif
        nz->a[i].entry = static_entry_new(cfg, nz->a[i].v, nz->a[i].z);
        if (nz->a[i].entry) reload_master_zone(nz->a[i].entry, nz->a[i].z);
    }
#ifdef KARIDNS_UNIT_TEST
    void (*hr)(void) = atomic_load_explicit(&snapshot_test_zones_read_hook, memory_order_acquire);
    if (hr) hr();
#endif
}

/* ---- 0.8: the zones and the rules of a reload come into force together ----
 * A request takes the snapshot, and with it the configuration that its zones belong to (snapshot_config()): who may ask, transfer, change or notify a zone is never looked up in another configuration
 * than the zone itself.  So a reload publishes both at once, when the new zones have been read (seconds, when they are big): until then the old zones are served with the old rules.
 * The zones that stay have one entry in both snapshots.  When the text of the configuration has changed, their files are read before the publication too, and what differs is kept back as `gate`: the
 * new versions are put in place just before the snapshot is, and those who still read by the configuration before get the version before (zone_version_for()).  Their writer locks are held from the
 * read to then: an update of such a zone waits, and is judged again by the new rules (handle_dynamic_update()).  That costs the memory of a second version of the zones whose content changes; with an
 * unchanged configuration the rules are the same before and after, and the files are read one after the other after the publication, as ever. */
_Thread_local server_config_t *t_config_next;

static void failed_zone_note(char *failed, size_t failed_sz, const char *domain) {
    if (!failed || failed_sz == 0) return;
    size_t used = strlen(failed);
    int w = snprintf(failed + used, failed_sz - used, "%s%s", used ? ", " : "", domain);
    if (w < 0 || (size_t)w >= failed_sz - used) {
        /* 入りきらない: 末尾を "..." にする */
        if (failed_sz >= 4) memcpy(failed + failed_sz - 4, "...", 4);
    }
}

static bool zone_is_primary_file(const zone_config_t *z) { return z->type && (strcmp(z->type, "master") == 0 || strcmp(z->type, "primary") == 0) && z->file; }

static void zone_file_said(const zone_db_entry_t *entry, const zone_config_t *z, bool skip_unchanged);

/* Does the reload read the file of this zone that stays?  (It says why not) */
static bool zone_file_is_due(const zone_db_entry_t *entry, const zone_config_t *z, bool skip_unchanged) {
    struct stat st;
    if (skip_unchanged && stat_via_dir_cache(z->file, &st) == 0 && zone_file_is_loaded(entry, &st)) {
        /* reconfig only: a full reload reads every zone file again (it also drops dynamic updates, RFC 2136
         * changes are not written back) */
        syslog(LOG_INFO, "[Config] zone '%s' file unchanged (mtime match), skipping reload", z->domain);
        return false;
    }
    if (zone_rollback_keeps_file(entry, z->file)) {
        /* karictl rollback: the file is the one whose data was rolled back; reading it again would bring that data back (reload <zone> force does) */
        syslog(LOG_INFO, "[Config] zone '%s' was rolled back and its file is unchanged since, keeping the rolled-back version", z->domain);
        return false;
    }
    zone_file_said(entry, z, skip_unchanged);
    return true;
}

/* The files of the zones that stay, before the publication; what differs is a gate.  Returns how many could not be read (they keep their data) */
static int stay_zones_read(server_config_t *cfg, bool skip_unchanged, new_zones_t *nz, char *failed, size_t failed_sz) {
    int nfailed = 0;
    size_t since_retire = 0;
    zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
    for (view_config_t *v = snap ? cfg->views : NULL; v; v = v->next) {
        const view_snapshot_t *vs = v->name ? snapshot_find_view(snap, v->name) : NULL;
        for (zone_config_t *z = vs ? v->zones : NULL; z; z = z->next) {
            if (!z->domain || !zone_is_primary_file(z)) continue;
            rcu_aux_read_lock();
            zone_db_entry_t *const entry = static_entry_to_keep(z, zdir_find_exact(vs, z->domain));
            rcu_aux_read_unlock();                            /* (the snapshot holds the entry) */
            zone_x_t *const x = entry ? zone_x_need(entry) : NULL;
            if (!x) continue;
            if (nz->ngate == nz->capgate) {
                const size_t nc = nz->capgate ? nz->capgate * 2 : 16;
                zone_file_read_t *const ng = realloc(nz->gate, nc * sizeof(*ng));
                if (ng) {
                    nz->gate = ng;
                    nz->capgate = nc;
                }
            }
            x->read_gen = (uint32_t)cfg->generation;                    /* (one decision for each reload) */
            if (!zone_file_is_due(entry, z, skip_unchanged)) continue;
            zone_file_read_t *const r = nz->ngate < nz->capgate ? &nz->gate[nz->ngate] : NULL;
            atomic_store_explicit(&x->read_hold, true, memory_order_relaxed);
            if (!r || zone_file_read(entry, z, r) != RELOAD_OK) {
                atomic_store_explicit(&x->read_hold, false, memory_order_relaxed);
                if (!r) syslog(LOG_ERR, "[Zone] (zone.load.memory) Out of memory reloading zone '%s'", entry->domain);
                nfailed++;
                failed_zone_note(failed, failed_sz, z->domain);
            } else if (version_same_image(r->old, r->next)) {      /* (nothing changes for anybody) */
                atomic_store_explicit(&x->read_hold, false, memory_order_relaxed);
                zone_file_served(r, rcu_writer_publish(&entry->rcu.active, r->next));
                if (++since_retire >= 1024) {
                    zone_retire_process(true);
                    since_retire = 0;
                }
            } else {
                atomic_fetch_add_explicit(&entry->snapshot_refs, 1, memory_order_relaxed);
                nz->ngate++;
            }
        }
    }
    release_zone_snapshot(snap);
    return nfailed;
}

/* What a catalog zone does not list any more goes before the rules change, as the last step before the rebuild: its members are judged by the old rules until then.  What it lists anew comes after the
 * rebuild, as ever: it has no data yet, and a zone { } of that name that the new configuration takes out is served until then.  undo: the rebuild failed, the members come back (without data) */
static void catalogs_leave(const new_zones_t *nz, bool undo) {
    for (size_t i = 0; i < nz->ngate; i++) {
        const zone_file_read_t *const r = &nz->gate[i];
        if (!r->zcfg->is_catalog) continue;
        const zone_config_t *const z = undo ? zone_entry_config(nz->before, r->entry) : r->zcfg;
        if (z) catalog_process_membership_of(r->entry, undo ? NULL : r->next, z, zone_vname(r->entry));
    }
}

static int rx_next_cmp(const void *a, const void *b) {
    const uint64_t x = ((const rx_next_t *)a)->entry->id, y = ((const rx_next_t *)b)->entry->id;
    return x < y ? -1 : x > y;
}

/* The settings that the primaries sent, for the new configuration (zone_entry_config()): they are in force with it, not at the next tick of the control thread.  The writer locks are held until then, all of
 * them together and taken in one order, that of the numbers of the entries (nobody else holds two) */
static void rx_zones_make(server_config_t *cfg, new_zones_t *nz) {
    zone_db_snapshot_t *const snap = acquire_retained_zone_snapshot();
    bool room = true;
    for (size_t v = 0; room && snap && v < snap->view_count; v++) {
        size_t n = 0;
        zdir_elem_t *const *const tick = zdir_tick_list(&snap->views[v], &n);
        for (size_t i = 0; i < n; i++) {
            zone_db_entry_t *const entry = view_owns_elem(tick[i]) ? zdir_entry(tick[i]) : NULL;
            if (!entry || !atomic_load_explicit(&entry->rx_present, memory_order_relaxed)) continue;
            if (nz->nrx == nz->caprx) {
                const size_t nc = nz->caprx ? nz->caprx * 2 : 16;
                rx_next_t *const nr = realloc(nz->rx, nc * sizeof(*nr));
                if (!nr) {
                    syslog(LOG_ERR, "[AXFR] zone '%s': out of memory for the settings received from the primaries: they follow the new configuration a second later", entry->domain);
                    room = false;
                    break;
                }
                nz->rx = nr;
                nz->caprx = nc;
            }
            atomic_fetch_add_explicit(&entry->snapshot_refs, 1, memory_order_relaxed);
            nz->rx[nz->nrx++] = (rx_next_t){ .entry = entry };
        }
    }
    release_zone_snapshot(snap);
    if (nz->nrx > 1) qsort(nz->rx, nz->nrx, sizeof(*nz->rx), rx_next_cmp);
    const size_t all = nz->nrx;
    nz->nrx = 0;
    for (size_t i = 0; i < all; i++) {
        zone_db_entry_t *const entry = nz->rx[i].entry;
        rx_next_t r = { 0 };
        pthread_mutex_lock(&entry->writer_lock);
        rcu_aux_read_lock();
        const bool made = zone_x(entry) && zone_x(entry)->rx_sh && rx_make_locked(entry, cfg, &r);
        rcu_aux_read_unlock();
        if (!made) {
            pthread_mutex_unlock(&entry->writer_lock);
            zone_entry_unref(entry);
            continue;
        }
        if (!r.next) {                                 /* (there are none any more: who reads by the new configuration has to see that at the same moment) */
            r.next = calloc(1, sizeof(*r.next));
            if (r.next) r.next->none = true;
        }
        nz->rx[nz->nrx++] = r;
    }
}

/* The new versions in place, for those who read by the new configuration */
static void gates_set(new_zones_t *nz, const server_config_t *cfg) {
    for (size_t i = 0; i < nz->nrx; i++) {
        rx_next_t *const r = &nz->rx[i];
        zone_x_t *const x = zone_x(r->entry);
        if (r->next) {
            r->next->gen = cfg->generation;
            r->next->before = rx_slot_get(&x->rxcfg);
            rx_slot_set(&x->rxcfg, r->next);
        }
    }
    for (size_t i = 0; i < nz->ngate; i++) {
        zone_file_read_t *const r = &nz->gate[i];
        zone_x_t *const x = zone_x(r->entry);
        atomic_store_explicit(&x->gate_old, r->old, memory_order_relaxed);
        atomic_store_explicit(&x->gate_gen, cfg->rules_gen, memory_order_release);
        atomic_store_explicit(&r->entry->gated, true, memory_order_release);
        atomic_store_explicit(&r->entry->rcu.active, r->next, memory_order_release);
    }
}

/* in_force: the configuration and the snapshot are published; the versions before are read until nobody has the configuration before any more.  Else nothing happened: the new versions go */
static void gates_done(new_zones_t *nz, server_config_t *cfg, bool in_force) {
    for (size_t i = 0; i < nz->nrx; i++) {
        rx_next_t *const r = &nz->rx[i];
        zone_x_t *const x = zone_x(r->entry);
        if (in_force) {
            rx_config_t *const old = r->next ? r->next->before : rx_slot_get(&x->rxcfg);
            if (!r->next) rx_slot_set(&x->rxcfg, r->next);      /* (no memory for the word that there are none) */
            rx_made_locked(r, old, cfg->generation, rcu_writer_advance_epoch());
        } else {
            rx_config_free(r->next);
            free(r->note);
        }
        pthread_mutex_unlock(&r->entry->writer_lock);
        zone_entry_unref(r->entry);
    }
    free(nz->rx);
    nz->rx = NULL;
    nz->nrx = nz->caprx = 0;
    const uint64_t epoch = in_force && nz->ngate > 0 ? rcu_writer_advance_epoch() : 0;
    for (size_t i = 0; i < nz->ngate; i++) {
        zone_file_read_t *const r = &nz->gate[i];
        zone_db_entry_t *const entry = r->entry;
        if (in_force) {
            /* (not before: the history is not of one configuration.  With other rules for its transfers not at all: what the version before had is not for who may transfer the zone now, ixfr_rules_of()) */
            rcu_aux_read_lock();
            const bool same_rules = nz->before && ixfr_rules_of(nz->before, entry) == ixfr_rules_of(cfg, entry);
            rcu_aux_read_unlock();
            if (same_rules) compute_ixfr_diff(entry, r->old, r->next);
            atomic_store_explicit(&zone_x(entry)->read_hold, false, memory_order_relaxed);
            zone_file_served(r, epoch);
        } else {
            zone_version_free(r->next);
            atomic_store_explicit(&zone_x(entry)->read_hold, false, memory_order_relaxed);
            pthread_mutex_unlock(&entry->writer_lock);
        }
        zone_entry_unref(entry);
    }
    free(nz->gate);
    nz->gate = NULL;
    nz->ngate = nz->capgate = 0;
}

/* the rebuild is at this zone { } (it asks in the order of the configuration): its entry, if it was read and is needed */
static zone_db_entry_t *new_zones_take(new_zones_t *nz, const zone_config_t *z, bool needed) {
    if (!nz || nz->next >= nz->n || nz->a[nz->next].z != z) return NULL;
    new_zone_t *const e = &nz->a[nz->next++];
    zone_db_entry_t *const entry = needed ? e->entry : NULL;
    if (entry) e->entry = NULL;
    return entry;
}

static void new_zones_free(new_zones_t *nz) {
    for (size_t i = 0; i < nz->n; i++) free_zone_db_entry(nz->a[i].entry);
    free(nz->a);
}

/* Does the configuration in force have a zone of this name that the served snapshot does not know yet (the rebuild for it reads its files now, or it failed)?  A catalog member of the name is in no list of
 * members any more then (catalog_process_membership()), but it is served until the zone is: the rebuild drops it. */
static bool member_waits_for_zone_locked(const zone_db_snapshot_t *snap, const char *view, const char *name) {
    bool waits = false;
    rcu_aux_read_lock();
    server_config_t *cfg = acquire_config_snapshot();
    if (cfg && snap->built_cfg && (snap->built_cfg != cfg || snap->built_gen != cfg->generation))
        waits = find_zone_config_in_view(cfg, view, name) != NULL || config_view_names_in_view(cfg, view, name);
    release_config_snapshot(cfg);
    rcu_aux_read_unlock();
    return waits;
}

/* the members of the catalog that the list `want` names no more (another unique-id is another member, RFC 9432 §5.4), of those that are served as its members now.  Out of memory: the list is not complete, and the
 * pass deletes the copies of the others */
static void members_leaving(const char *view, zone_db_entry_t *cat, const catalog_member_id_t *want, int nwant, char ***out, size_t *n) {
    size_t cap = 0;
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    const zone_db_snapshot_t *snap = atomic_load_explicit(&g_zone_db_active, memory_order_acquire);
    const view_snapshot_t *vs = snap ? snapshot_find_view((zone_db_snapshot_t *)snap, view) : NULL;
    const zone_x_t *cx = zone_xr(cat);
    int *ht = NULL, *chain = NULL;
    size_t hs = 0;
    if (vs && vs->dir && cx->catalog_member_count > 0) catalog_member_hash_build(want, nwant, &ht, &chain, &hs);
    for (int i = 0; vs && vs->dir && i < cx->catalog_member_count; i++) {
        const catalog_member_id_t *m = &cx->catalog_members[i];
        if (catalog_member_index(want, nwant, ht, chain, hs, m->domain, m->unique_id) >= 0) continue;
        const zone_db_entry_t *e = zdir_entry(zdir_lookup(vs->dir, m->domain));
        if (!e || !e->is_catalog_member || strcmp(zone_entry_catalog_uid(e), m->unique_id) != 0 || member_waits_for_zone_locked(snap, view, m->domain)) continue;
        if (!names_add(out, n, &cap, e->domain)) break;
    }
    free(ht);
    free(chain);
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
}

static zone_db_snapshot_t *rebuild_snapshot(server_config_t *active_config, const char *catalog_view_name, zone_db_entry_t *catalog_entry_to_update, const zone_config_t *catalog_cfg,
                                            catalog_member_id_t *new_desired_members, int new_desired_count, new_zones_t *nz, uint64_t catalog_order);
/* A rebuild without new zones of a reload; of a catalog that has a new version when catalog_entry_to_update is one.  catalog_order: the publish_order of that version, 0: it is not known */
static zone_db_snapshot_t *rebuild_and_leave(server_config_t *active_config, const char *catalog_view_name, zone_db_entry_t *catalog_entry_to_update, const zone_config_t *catalog_cfg,
                                             catalog_member_id_t *new_desired_members, int new_desired_count, uint64_t catalog_order) {
    /* 0.8: the copies of the members that leave go first (dns_xfr_store.c leave_begin()): a restart, or the member that is back a moment later, must not find them */
    const xfr_store_ops_t *const xo = atomic_load_explicit(&g_xfr_ops, memory_order_acquire);
    char **left = NULL;
    size_t nleft = 0;
    void *h = NULL;
    if (!active_config && catalog_entry_to_update && catalog_view_name && xo && xo->leave_begin) {
        members_leaving(catalog_view_name, catalog_entry_to_update, new_desired_members, new_desired_count, &left, &nleft);
        if (nleft) h = xo->leave_begin(catalog_view_name, (const char *const *)left, nleft);
    }
    zone_db_snapshot_t *const ns = rebuild_snapshot(active_config, catalog_view_name, catalog_entry_to_update, catalog_cfg, new_desired_members, new_desired_count, NULL, catalog_order);
    if (h) xo->leave_end(h, ns != NULL);
    names_free(left, nleft);
    return ns;
}
zone_db_snapshot_t *rebuild_zone_db_snapshot(
    server_config_t *active_config,
    const char *catalog_view_name,
    zone_db_entry_t *catalog_entry_to_update,
    const zone_config_t *catalog_cfg,
    catalog_member_id_t *new_desired_members, int new_desired_count) 
{
    return rebuild_and_leave(active_config, catalog_view_name, catalog_entry_to_update, catalog_cfg, new_desired_members, new_desired_count, 0);
}
zone_db_snapshot_t *rebuild_catalog_members(const char *view, zone_db_entry_t *catalog, const zone_config_t *cfg, catalog_member_id_t *members, int n, uint64_t order) {
    return rebuild_and_leave(NULL, view, catalog, cfg, members, n, order);
}
void catalog_made_broken(zone_db_entry_t *catalog, uint64_t order) {
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    zone_x_t *const x = zone_x(catalog);
    if (x && atomic_load_explicit(&x->catalog_made, memory_order_relaxed) != 0) atomic_store_explicit(&x->catalog_made, order, memory_order_release);
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);
}

static zone_db_snapshot_t *rebuild_snapshot(server_config_t *active_config, const char *catalog_view_name, zone_db_entry_t *catalog_entry_to_update, const zone_config_t *catalog_cfg,
                                            catalog_member_id_t *new_desired_members, int new_desired_count, new_zones_t *nz, uint64_t catalog_order) {
    bool members_lost = false;                                /* (no memory for one of them: the others are made, and the next tick makes this one) */
    pthread_mutex_lock(&g_zone_db_rebuild_lock);
    zone_db_snapshot_t *old_snap = atomic_load_explicit(&g_zone_db_active, memory_order_acquire);
    zone_db_snapshot_t *new_snap = calloc(1, sizeof(zone_db_snapshot_t));
    /* A catalog delta takes over new_desired_members: the entry keeps them on success, and every failure below frees them (the
     * caller has nothing to free after a NULL return; a full reload passes none) */
    if (!new_snap) {
        free_catalog_member_ids(new_desired_members, new_desired_count);
        abort_rebuild_snapshot(NULL, "new_snap");
        return NULL;
    }

    bool reused = false;
    burst_yield_t by = BURST_YIELD_INIT;
    if (active_config && snapshot_views_reusable(old_snap, active_config)) {
        /* MODE: Full Config Reload, no zone set changed: the views are copies of the old ones (O(views), not O(zones)) */
        int view_count = 0;
        for (view_config_t *v = active_config->views; v; v = v->next) view_count++;
        new_snap->view_count = view_count;
        new_snap->ixfr_history = active_config->ixfr_history;
        new_snap->views = view_count > 0 ? calloc(view_count, sizeof(view_snapshot_t)) : NULL;
        if (view_count > 0 && !new_snap->views) {
            abort_rebuild_snapshot(new_snap, "new_snap->views");
            return NULL;
        }
        atomic_init(&new_snap->reader_count, 0);
        int vidx = 0;
        for (view_config_t *v = active_config->views; v; v = v->next, vidx++) {
            if (!view_copy_from_old(new_snap, &new_snap->views[vidx], v, snapshot_find_view(old_snap, v->name), active_config,
                                    old_snap->ixfr_history != active_config->ixfr_history)) {
                abort_rebuild_snapshot(new_snap, "view copy");
                return NULL;
            }
        }
        dbreg_pending_drop_gone_locked(active_config);
        reused = true;
        g_rebuild_sets_changed = false;
        logev_post(LOGC_GENERAL, 1, NULL, 0, "[Core] zone snapshot: no view's set of zones changed, the %d view(s) are copied (no zone entry is made or dropped)", view_count);
    } else if (active_config) {
        // MODE: Full Config Reload
        g_rebuild_sets_changed = true;
        g_dbreg_force_full = false;
        new_snap->ixfr_history = active_config->ixfr_history;
        
        int max_valid_members = 0;
        if (old_snap && old_snap->views) {
            for (size_t v = 0; v < old_snap->view_count; v++) {
                zdir_iter_t it;
                zdir_iter_init(&it, &old_snap->views[v]);
                for (zdir_elem_t *el; (el = zdir_iter_next(&it));) {
                    zone_db_entry_t *entry = zdir_entry(el);
                    if (!entry || !view_owns_elem(el)) continue;
                    burst_yield(&by);
                    if (zone_xr(entry)->catalog_member_count > 0) {
                        max_valid_members += zone_xr(entry)->catalog_member_count;
                    }
                }
            }
        }
        catalog_member_id_t *valid_members = max_valid_members > 0 ? calloc(max_valid_members, sizeof(catalog_member_id_t)) : NULL;
        if (max_valid_members > 0 && !valid_members) {
            abort_rebuild_snapshot(new_snap, "valid_members");
            return NULL;
        }
        int valid_member_count = 0;
        
        if (old_snap && old_snap->views) {
            for (size_t v = 0; v < old_snap->view_count; v++) {
                const view_config_t *nv = active_config->views;
                while (nv && !(nv->name && old_snap->views[v].name && strcasecmp(nv->name, old_snap->views[v].name) == 0)) nv = nv->next;
                zdir_iter_t it;
                zdir_iter_init(&it, &old_snap->views[v]);
                for (zdir_elem_t *el; (el = zdir_iter_next(&it));) {
                    zone_db_entry_t *entry = zdir_entry(el);
                    if (!entry || !view_owns_elem(el)) continue;
                    burst_yield(&by);
                    /* (a catalog consumer of the database that "database none;", or a zone of the configuration with its name, hides from this rebuild on: its members go with it) */
                    const bool leaves = entry->source == ZONE_SRC_DB && nv && (nv->database_none || view_cfg_has(nv, entry->domain));
                    if (atomic_load_explicit(&zone_xr(entry)->catalog_made, memory_order_relaxed) != 0) {      /* (0.8 B3: a catalog zone that is none any more; as one again it has to be read anew) */
                        const zone_config_t *const zc = zone_entry_config(active_config, entry);
                        if (!zc || !zc->is_catalog || leaves) atomic_store_explicit(&zone_x(entry)->catalog_made, 0, memory_order_release);
                    }
                    if (zone_xr(entry)->catalog_member_count > 0) {
                        const zone_config_t *zcfg = zone_entry_config(active_config, entry);
                        if (zcfg && zcfg->is_catalog && !leaves) {
                            for (int k = 0; k < zone_xr(entry)->catalog_member_count; k++) {
                                valid_members[valid_member_count++] = zone_xr(entry)->catalog_members[k];
                            }
                        } else {
                            {
                                zone_x_t *cx = zone_x(entry);
                                free_catalog_member_ids(cx->catalog_members, cx->catalog_member_count);
                                cx->catalog_members = NULL;
                                cx->catalog_member_count = 0;
                            }
                            
                            int p = 0;
                            while (p < g_pending_coo_count) {
                                if (strcasecmp(g_pending_coo[p].old_catalog, entry->domain) == 0) {
                                    if (p < g_pending_coo_count - 1) {
                                        g_pending_coo[p] = g_pending_coo[g_pending_coo_count - 1];
                                    }
                                    g_pending_coo_count--;
                                } else {
                                    p++;
                                }
                            }
                        }
                    }
                }
            }
        }

        /* 旧メンバーが有効かは (名前, unique-id) のハッシュで引く (メンバー数の 2 乗にしない) */
        int *vm_ht = NULL, *vm_chain = NULL;
        size_t vm_hsize = 0;
        catalog_member_hash_build(valid_members, valid_member_count, &vm_ht, &vm_chain, &vm_hsize);

        int view_count = 0;
        for (view_config_t *v = active_config->views; v; v = v->next) view_count++;
        
        new_snap->view_count = view_count;
        if (view_count > 0) {
            new_snap->views = calloc(view_count, sizeof(view_snapshot_t));
            if (!new_snap->views) {
                { free(valid_members); free(vm_ht); free(vm_chain); }
                abort_rebuild_snapshot(new_snap, "new_snap->views");
                return NULL;
            }
        }
        atomic_init(&new_snap->reader_count, 0);

        int vidx = 0;
        for (view_config_t *v = active_config->views; v; v = v->next, vidx++) {
            view_snapshot_t *vs = &new_snap->views[vidx];
            vs->name = v->name ? strdup(v->name) : strdup("");
            vs->rrl_scope = rrl_view_scope(v->name);
            if (!vs->name) {
                { free(valid_members); free(vm_ht); free(vm_chain); }
                abort_rebuild_snapshot(new_snap, "vs->name");
                return NULL;
            }
            if (!view_set_match_lists(new_snap, vs, v->match_clients, v->match_clients_count, v->acl.match, v->acl.match_dst)) {
                { free(valid_members); free(vm_ht); free(vm_chain); }
                abort_rebuild_snapshot(new_snap, "vs->match_clients");
                return NULL;
            }

            int static_count = 0;
            for (zone_config_t *z = v->zones; z; z = z->next) static_count++;

            /* 同じ名前の旧 view。ゾーンごとの照合はその view の索引と設定の索引で行う
             * (旧エントリを線形に探すと reload がゾーン数の 2 乗になる) */
            view_snapshot_t *old_view = (old_snap && v->name) ? snapshot_find_view(old_snap, v->name) : NULL;
            vs->db_none = v->database_none;
            if (old_view && old_view->db_none != vs->db_none)
                syslog(LOG_NOTICE, vs->db_none ? "[DB] view '%s' takes no zones of the database now (database none): the ones it has are not served any more"
                                               : "[DB] view '%s' takes zones of the database again: the ones it had are served", v->name);

            if (!(vs->dir = zdir_new())) {
                { free(valid_members); free(vm_ht); free(vm_chain); }
                abort_rebuild_snapshot(new_snap, "vs->dir");
                return NULL;
            }
            refused_link_locked(vs);

            /* the members of the catalog zones that stay, which no zone { } of this view replaces (the old view's elements: a zone shared from
             * another view is not one of them) */
            zdir_elem_t **member_els = NULL;
            size_t dynamic_count = 0, member_cap = 0;
            bool member_oom = false;
            zdir_iter_t oit;
            zdir_iter_init(&oit, old_view);
            for (zdir_elem_t *oel; (oel = zdir_iter_next(&oit));) {
                zone_db_entry_t *entry = zdir_entry(oel);
                burst_yield(&by);
                if (entry && view_owns_elem(oel) && entry->is_catalog_member &&
                    catalog_member_index(valid_members, valid_member_count, vm_ht, vm_chain, vm_hsize,
                                         entry->domain, zone_entry_catalog_uid(entry)) >= 0 &&
                    !view_cfg_has(v, entry->domain) && !dbreg_takes_name_back_locked(v, entry->domain)) {      /* (D17-1: the DB zone of the name takes its place, below) */
                    if (!dplan_push(&member_els, &dynamic_count, &member_cap, oel)) {
                        member_oom = true;
                        break;
                    }
                }
            }

            /* DB zones (beta design 4.5): the registry's elements of this view that no configured zone hides */
            zdir_elem_t **db_list = NULL;
            size_t db_n = member_oom ? (size_t)-1 : dbreg_collect_view_locked(v, &db_list);
            if (db_n == (size_t)-1 || !zdir_reserve(vs->dir, static_count + dynamic_count + db_n)) {
                free(db_list);
                free(member_els);
                { free(valid_members); free(vm_ht); free(vm_chain); }
                abort_rebuild_snapshot(new_snap, "db_list");
                return NULL;
            }

            int64_t order = 0;
            unsigned n_kept = 0, n_new = 0;        /* (the debug 1 summary of the view below) */
            for (zone_config_t *z = v->zones; z; z = z->next) {
                zdir_elem_t *old_el = (old_view && z->domain) ? zdir_find_exact(old_view, z->domain) : NULL;
                zone_db_entry_t *old = old_el && view_owns_elem(old_el) ? zdir_entry(old_el) : NULL;
                zone_db_entry_t *entry = static_entry_to_keep(z, old_el);
                zone_db_entry_t *const read = new_zones_take(nz, z, !entry);
                if (old) {
                    /* O-13: type が変わったゾーンと、静的ゾーンで上書きされたカタログ
                     * メンバーは再利用しない。is_secondary や EXPIRE、転送の状態は
                     * エントリ作成時に決まるので、新しいエントリを作る (旧エントリは
                     * 削除されたゾーンと同じく旧スナップショットとともに解放される)。*/
                    if (entry) {
                        n_kept++;
                        atomic_fetch_add_explicit(&entry->snapshot_refs, 1, memory_order_release);
                        /* B-3: ixfr-history may have changed; a lower depth drops the oldest diffs now */
                        ixfr_history_set_depth(entry, ixfr_history_effective(active_config, z));
                    } else {
                        syslog(LOG_NOTICE, "[Core] zone '%s' in view '%s' changed type or replaces a catalog member; recreating the zone entry",
                               z->domain, v->name ? v->name : "");
                    }
                }
                if (!entry) {
                    n_new++;
                    logev_post(LOGC_GENERAL, 1, NULL, 0, "[Core] zone '%s' in view '%s': %s, a new zone entry%s", z->domain ? z->domain : "", v->name ? v->name : "",
                               old ? "its type changed or it replaces a catalog member" : "not in the zones before", read ? " (its file was read)" : z->file ? " (its file is read now)" : "");
                    entry = read ? read : static_entry_new(active_config, v, z);
                    if (entry && !read && z->file) {
                        long_work_t *const work = long_work_suspend();      /* (the attaches of zones that queries wait for want this lock) */
                        reload_master_zone(entry, z);
                        long_work_resume(work);
                    }
                }
                zdir_elem_t *el = entry ? zdir_elem_new_owned(entry, ZDIR_K_STATIC, order++) : NULL;
                if (!el) {
                    if (entry) zone_entry_unref(entry);       /* (the directory's reference of a reused entry, or a new entry's only one) */
                    syslog(LOG_ERR, "[Core] Failed to allocate memory for zone '%s' in view '%s', skipping this zone this reload cycle",
                           z->domain ? z->domain : "unknown", v->name ? v->name : "unknown");
                    if (v->replicates) {                      /* (0.8 B3: a feed could take the name that is missing) */
                        free(db_list);
                        free(member_els);
                        { free(valid_members); free(vm_ht); free(vm_chain); }
                        abort_rebuild_snapshot(new_snap, "a zone of a view that takes feeds");
                        return NULL;
                    }
                    continue;
                }
                zdir_elem_t *dup = zdir_insert(vs->dir, el);
                if (dup && (dup->kind & ZDIR_K_OWNED)) zdir_elem_release(dup);
            }

            /* 有効なカタログメンバーのうち、静的な zone{} で上書きされていないものを引き継ぐ */
            for (size_t k = 0; k < dynamic_count; k++) {
                zone_db_entry_t *entry = zdir_entry(member_els[k]);
                atomic_fetch_add_explicit(&entry->snapshot_refs, 1, memory_order_release);
                ixfr_history_set_depth(entry, ixfr_history_effective(active_config, NULL));
                zdir_elem_t *el = zdir_elem_new_owned(entry, 0, order++);
                if (!el) {
                    syslog(LOG_ERR, "[Catalog] Failed to allocate memory for member '%s', dropping it this reload cycle", entry->domain);
                    zone_entry_unref(entry);
                    if (v->replicates) {                      /* (as above) */
                        free(db_list);
                        free(member_els);
                        { free(valid_members); free(vm_ht); free(vm_chain); }
                        abort_rebuild_snapshot(new_snap, "a member of a view that takes feeds");
                        return NULL;
                    }
                    continue;
                }
                zdir_elem_t *dup = zdir_insert(vs->dir, el);
                if (dup && (dup->kind & ZDIR_K_OWNED)) zdir_elem_release(dup);
            }
            free(member_els);
            if (!replicas_carry(vs, old_view, v, active_config, &order) || !zones_hold_over(vs, old_snap, old_view, v, active_config, &order)) {
                free(db_list);
                { free(valid_members); free(vm_ht); free(vm_chain); }
                abort_rebuild_snapshot(new_snap, "the zones of the feeds of other servers");
                return NULL;
            }
            rcu_aux_read_lock();       /* B7a: a DB zone's settings block can be replaced (and freed after a grace period) meanwhile */
            for (size_t k = 0; k < db_n; k++) {
                burst_yield(&by);
                zone_db_entry_t *dbe = zdir_entry(db_list[k]);
                if (dbe) ixfr_history_set_depth(dbe, ixfr_history_effective(active_config, zone_entry_config(active_config, dbe)));     /* (a zone out of memory has no history) */
                zdir_elem_t *dup = zdir_insert(vs->dir, db_list[k]);      /* (none: a name that a zone { } has is not in the list, and no member was kept for one that is) */
                if (dup && (dup->kind & ZDIR_K_OWNED)) zdir_elem_release(dup);
            }
            rcu_aux_read_unlock();
            free(db_list);
            logev_post(LOGC_GENERAL, 1, NULL, 0, "[Core] zone snapshot, view '%s': %u zone(s) of the configuration kept (their data stays until the file check), %u new, "
                       "%zu catalog member(s) carried over, %zu database zone(s)", v->name ? v->name : "", n_kept, n_new, dynamic_count, db_n);
        }
        { free(valid_members); free(vm_ht); free(vm_chain); }

    } else {
        // MODE: Catalog Delta Update
        if (!catalog_entry_to_update) {
            free_catalog_member_ids(new_desired_members, new_desired_count);
            abort_rebuild_snapshot(new_snap, "null catalog_entry_to_update");
            return NULL;
        }
        if (old_snap) new_snap->ixfr_history = old_snap->ixfr_history;
        const view_snapshot_t *const hidden_in = catalog_entry_to_update->source == ZONE_SRC_DB ? snapshot_find_view(old_snap, catalog_view_name) : NULL;
        if (hidden_in && snap_view_hides_db(hidden_in, catalog_entry_to_update->domain)) {      /* (a transfer of the consumer ended after the reconfiguration that hid it) */
            free_catalog_member_ids(new_desired_members, new_desired_count);
            free_zone_db_snapshot(new_snap);
            pthread_mutex_unlock(&g_zone_db_rebuild_lock);
            return NULL;
        }
        
        // Step A: the CoO intentions of this catalog (acting as $OLDCATZ) are made here and put in force with the rest of the change (cat_coo_apply()):
        // nothing is changed while the change can still fail
        pending_coo_t *coo_new = calloc(new_desired_count > 0 ? new_desired_count : 1, sizeof(pending_coo_t));
        size_t coo_new_n = 0;
        cat_ops_t cops;
        memset(&cops, 0, sizeof(cops));
        if (!coo_new) {
            free_catalog_member_ids(new_desired_members, new_desired_count);
            abort_rebuild_snapshot(new_snap, "catalog CoO intentions");
            return NULL;
        }
        for (int i = 0; i < new_desired_count; i++) {
            if (strlen(new_desired_members[i].coo_target) > 0) {
                pending_coo_t *c = &coo_new[coo_new_n++];
                strncpy(c->domain, new_desired_members[i].domain, sizeof(c->domain) - 1);
                strncpy(c->old_catalog, catalog_entry_to_update->domain, sizeof(c->old_catalog) - 1);
                strncpy(c->new_catalog, new_desired_members[i].coo_target, sizeof(c->new_catalog) - 1);
            }
        }

        int added_count = 0;
        int removed_count = 0;
        catalog_member_id_t *added_members = calloc(new_desired_count > 0 ? new_desired_count : 1, sizeof(catalog_member_id_t));
        catalog_member_id_t *removed_members = calloc(zone_xr(catalog_entry_to_update)->catalog_member_count > 0 ? zone_xr(catalog_entry_to_update)->catalog_member_count : 1, sizeof(catalog_member_id_t));
        catalog_member_id_t *coo_evicted_members = calloc(new_desired_count > 0 ? new_desired_count : 1, sizeof(catalog_member_id_t));
        if (!added_members || !removed_members || !coo_evicted_members) {
            if (added_members) free(added_members);
            if (removed_members) free(removed_members);
            if (coo_evicted_members) free(coo_evicted_members);
            free(coo_new);
            free_catalog_member_ids(new_desired_members, new_desired_count);
            abort_rebuild_snapshot(new_snap, "catalog member allocations");
            return NULL;
        }
        int coo_evicted_count = 0;

        int filtered_count = 0;
        view_snapshot_t *target_view = NULL;
        if (old_snap && old_snap->views) {
            for (size_t v = 0; v < old_snap->view_count; v++) {
                if (old_snap->views[v].name && catalog_view_name &&
                    strcasecmp(old_snap->views[v].name, catalog_view_name) == 0) {
                    target_view = &old_snap->views[v];
                    break;
                }
            }
        }

        // Ephemeral hash table for zone_xr(catalog_entry_to_update)->catalog_members
        int *cur_hash_table = NULL;
        int *cur_chain_next = NULL;
        size_t cur_hash_size = 0;
        int cur_count = zone_xr(catalog_entry_to_update)->catalog_member_count;
        catalog_member_hash_build(zone_xr(catalog_entry_to_update)->catalog_members, cur_count,
                                  &cur_hash_table, &cur_chain_next, &cur_hash_size);

        for (int i = 0; i < new_desired_count; i++) {
            int cur_idx = catalog_member_index(zone_xr(catalog_entry_to_update)->catalog_members, cur_count,
                                               cur_hash_table, cur_chain_next, cur_hash_size,
                                               new_desired_members[i].domain, new_desired_members[i].unique_id);
            zdir_elem_t *tel = target_view && target_view->dir ? zdir_lookup(target_view->dir, new_desired_members[i].domain) : NULL;
            zone_db_entry_t *existing = zdir_entry(tel);
            /* (D17-1: a member that gave its name to a DB zone is still in the list of the catalog, but is not there, and a feed can have got the name since; an element without an entry is a DB zone that is
             * out of memory) */
            bool found = cur_idx >= 0 && (!target_view || (existing && existing->source != ZONE_SRC_DB && !entry_is_replica(existing)));
            if (found && target_view &&
                !catalog_groups_equal(&new_desired_members[i], &zone_xr(catalog_entry_to_update)->catalog_members[cur_idx])) {
                /* R-28: group だけの変更はメンバーの削除と追加にしない (RFC 9432 §4.3.2, §5.4) */
                if (existing && existing->is_catalog_member &&
                    strcasecmp(zone_entry_catalog_owner(existing), catalog_entry_to_update->domain) == 0) {
                    cat_op_t *op = cat_op_add(&cops, CAT_OP_GROUPS, existing);
                    if (op) {
                        op->m = new_desired_members[i];
                        op->log = true;
                    }
                }
            }

            bool member_accepted = true;
            bool needs_creation = true;

            if (!found) {
                if (target_view) {
                    if (existing && existing->is_catalog_member) {
                        if (strcasecmp(zone_entry_catalog_owner(existing), catalog_entry_to_update->domain) != 0) {
                            bool valid_coo = false;
                            for (int p = 0; p < g_pending_coo_count; p++) {
                                if (strcasecmp(g_pending_coo[p].domain, new_desired_members[i].domain) == 0 &&
                                    strcasecmp(g_pending_coo[p].old_catalog, zone_entry_catalog_owner(existing)) == 0 &&
                                    strcasecmp(g_pending_coo[p].new_catalog, catalog_entry_to_update->domain) == 0) {
                                    valid_coo = true; break;
                                }
                            }
                            if (valid_coo) {
                                zone_db_entry_t *old_catalog_entry = find_catalog_parent_in_snapshot(target_view, zone_entry_catalog_owner(existing));
                                if (old_catalog_entry) {
                                    cat_op_t *op = cat_op_add(&cops, CAT_OP_BOOKKEEP, old_catalog_entry);
                                    if (op) {
                                        snprintf(op->m.unique_id, sizeof(op->m.unique_id), "%s", zone_entry_catalog_uid(existing));
                                        snprintf(op->m.domain, sizeof(op->m.domain), "%s", new_desired_members[i].domain);
                                    }
                                }
                                if (strcmp(zone_entry_catalog_uid(existing), new_desired_members[i].unique_id) == 0) {
                                    // Retain state
                                    syslog(LOG_INFO, "[Catalog] CoO transfer: retained state for '%s' (unique-id: %s), owner %s -> %s",
                                           existing->domain, zone_entry_catalog_uid(existing), zone_entry_catalog_owner(existing), catalog_entry_to_update->domain);
                                    cat_op_t *oop = cat_op_add(&cops, CAT_OP_OWNER, existing);
                                    if (oop && !(oop->owner = strdup(catalog_entry_to_update->domain))) cops.oom = true;
                                    cat_op_t *gop = cat_op_add(&cops, CAT_OP_GROUPS, existing);
                                    if (gop) gop->m = new_desired_members[i];
                                    needs_creation = false;
                                } else {
                                    // State reset
                                    syslog(LOG_INFO, "[Catalog] CoO transfer: evicted old state for '%s' (old unique-id: %s, new unique-id: %s)",
                                           existing->domain, zone_entry_catalog_uid(existing), new_desired_members[i].unique_id);
                                    strncpy(coo_evicted_members[coo_evicted_count].unique_id, zone_entry_catalog_uid(existing), sizeof(coo_evicted_members[coo_evicted_count].unique_id) - 1);
                                    strncpy(coo_evicted_members[coo_evicted_count].domain, existing->domain, sizeof(coo_evicted_members[coo_evicted_count].domain) - 1);
                                    coo_evicted_count++;
                                }
                            } else {
                                syslog(LOG_WARNING, "[Catalog] Name collision for '%s' between '%s' and '%s'. Ignoring.", 
                                       new_desired_members[i].domain, zone_entry_catalog_owner(existing), catalog_entry_to_update->domain);
                                member_accepted = false;
                            }
                        }
                    } else if (catalog_member_blocked(catalog_entry_to_update->domain, catalog_view_name, new_desired_members[i].domain, true)) {
                        member_accepted = false;      /* D17-1: the DB zone, or the zone of a feed, came after catalog_process_membership() looked */
                    }
                }
            } else {
                needs_creation = false; // Already existed exactly in our catalog
            }

            if (member_accepted) {
                if (filtered_count != i) {
                    new_desired_members[filtered_count] = new_desired_members[i];
                }
                filtered_count++;
                if (needs_creation) {
                    added_members[added_count++] = new_desired_members[i];
                }
            } else {
                if (new_desired_members[i].groups) {
                    for (int g = 0; g < new_desired_members[i].group_count; g++) {
                        free(new_desired_members[i].groups[g]);
                    }
                    free(new_desired_members[i].groups);
                }
            }
        }
        if (cur_hash_table) free(cur_hash_table);
        if (cur_chain_next) free(cur_chain_next);
        new_desired_count = filtered_count;
        if (cops.oom) {                                 /* the record of the changes could not be kept: nothing was changed yet */
            free(added_members); free(removed_members); free(coo_evicted_members);
            free(coo_new);
            cat_ops_free(&cops);
            free_catalog_member_ids(new_desired_members, new_desired_count);   /* (the members the filter dropped were freed there; the count is the kept ones) */
            abort_rebuild_snapshot(new_snap, "catalog changes");
            return NULL;
        }

        // Ephemeral hash table for new_desired_members
        int *des_hash_table = NULL;
        int *des_chain_next = NULL;
        size_t des_hash_size = 0;
        catalog_member_hash_build(new_desired_members, new_desired_count,
                                  &des_hash_table, &des_chain_next, &des_hash_size);

        for (int i = 0; i < zone_xr(catalog_entry_to_update)->catalog_member_count; i++) {
            bool found = catalog_member_index(new_desired_members, new_desired_count,
                                              des_hash_table, des_chain_next, des_hash_size,
                                              zone_xr(catalog_entry_to_update)->catalog_members[i].domain,
                                              zone_xr(catalog_entry_to_update)->catalog_members[i].unique_id) >= 0;
            if (!found) {
                removed_members[removed_count++] = zone_xr(catalog_entry_to_update)->catalog_members[i];
            }
        }
        if (des_hash_table) free(des_hash_table);
        if (des_chain_next) free(des_chain_next);
        /* 0.7 M3, debug 1: the members that leave (the new ones have their INFO line below) */
        for (int i = 0; i < removed_count; i++)
            logev_post(LOGC_GENERAL, 1, NULL, 0, "[Catalog] catalog '%s': member '%s' (unique-id %s) is no longer listed; it is removed", catalog_entry_to_update->domain,
                       removed_members[i].domain, removed_members[i].unique_id);
        logev_post(LOGC_GENERAL, 1, NULL, 0, "[Catalog] catalog '%s' (view '%s'): %d member(s) listed, %d new, %d removed, %d reset by a change of ownership",
                   catalog_entry_to_update->domain, catalog_view_name ? catalog_view_name : "", new_desired_count, added_count, removed_count, coo_evicted_count);

        zone_db_entry_t **new_entries = calloc(added_count > 0 ? added_count : 1, sizeof(zone_db_entry_t*));
        if (!new_entries) {
            free(added_members); free(removed_members); free(coo_evicted_members);
            free(coo_new);
            cat_ops_free(&cops);
            free_catalog_member_ids(new_desired_members, new_desired_count);
            abort_rebuild_snapshot(new_snap, "catalog new_entries");
            return NULL;
        }
        int actual_added_count = 0;
        /* The new members are entries with their initial reference until the plan below wraps them in elements of the catalog view's
         * directory; an error before that frees them directly (free_zone_db_entry()). */
        for (int i = 0; i < added_count; i++) {
            zone_db_entry_t *entry = create_new_zone_entry(added_members[i].domain, catalog_view_name);
            if (!entry) {
                syslog(LOG_ERR, "[Catalog] Failed to allocate memory for member '%s' owned by %s, skipping",
                       added_members[i].domain, catalog_entry_to_update->domain);
                members_lost = true;
                continue;
            }
            ixfr_history_set_depth(entry, ixfr_history_effective(active_config, NULL));
            zone_x_t *mx = zone_x_need(entry);
            if (mx) {
                mx->owning_catalog_domain = strdup(catalog_entry_to_update->domain);
                mx->catalog_member_unique_id = strdup(added_members[i].unique_id);
            }
            if (!mx || !mx->owning_catalog_domain || !mx->catalog_member_unique_id) {
                syslog(LOG_ERR, "[Catalog] Failed to allocate memory for member '%s' owned by %s, skipping",
                       added_members[i].domain, catalog_entry_to_update->domain);
                free_zone_db_entry(entry);
                members_lost = true;
                continue;
            }
            syslog(LOG_INFO, "[Catalog] Added new member '%s' (unique-id: %s) owned by %s", added_members[i].domain, added_members[i].unique_id, catalog_entry_to_update->domain);
            entry->is_catalog_member = true;
            entry->source = ZONE_SRC_CATALOG;
            entry->kind = ZONE_KIND_SECONDARY;
            entry->is_secondary = true;
            zone_restore_pending_mark(entry);         /* 0.7: the member's stored copy is looked at before its first refresh */
            if (added_members[i].group_count > 0) {
                mx->groups = calloc(added_members[i].group_count, sizeof(char*));
                if (mx->groups) {
                    /* group_count counts the strings that were copied (catalog_entry_set_groups() does the same): a strdup() failure
                     * leaves no NULL inside the counted part */
                    for (int g = 0; g < added_members[i].group_count; g++) {
                        mx->groups[g] = strdup(added_members[i].groups[g]);
                        if (!mx->groups[g]) break;
                        mx->group_count = g + 1;
                    }
                }
            }
            bool has_master = catalog_cfg && zext(catalog_cfg)->masters_count > 0 && zext(catalog_cfg)->masters[0].ip != NULL;
            /* the key written on the first primaries element and the zone's tsig-key are kept apart: xfr_build_primaries() ranks them with the key of
             * the server statement that covers the primary (peer_key_name(): element, server statement, zone) */
            const char *elem_key = has_master ? zext(catalog_cfg)->masters[0].key : NULL;
            const char *zone_key = catalog_cfg ? zext(catalog_cfg)->tsig_key : NULL;
            if (elem_key && !elem_key[0]) elem_key = NULL;
            if (zone_key && !zone_key[0]) zone_key = NULL;
            if (has_master || zone_key) {
                mx->catalog_master = calloc(1, sizeof(*mx->catalog_master));
                if (mx->catalog_master && has_master) {
                    strncpy(mx->catalog_master->ip, zext(catalog_cfg)->masters[0].ip, sizeof(mx->catalog_master->ip) - 1);
                    mx->catalog_master->port = zext(catalog_cfg)->masters[0].port;
                    mx->catalog_master->via = zext(catalog_cfg)->masters[0].via;
                }
                if (mx->catalog_master && elem_key)
                    strncpy(mx->catalog_master->key, elem_key, sizeof(mx->catalog_master->key) - 1);
                if (mx->catalog_master && zone_key)
                    strncpy(mx->catalog_master->zone_key, zone_key, sizeof(mx->catalog_master->zone_key) - 1);
            }
            atomic_store_explicit(&entry->refresh_now, true, memory_order_release);
            new_entries[actual_added_count++] = entry;
        }
        added_count = actual_added_count;

        /* D1a: the new snapshot lists the same directories as the old one.  The catalog view's directory is changed in place (the
         * removed and evicted members leave, the new ones come in, the DB zones that a new member hides are replaced by it and those
         * that a removed member hid come back): the work is proportional to the members that change, whatever the number of zones.
         * Everything that can fail is done before the first change. */
        free(new_snap);
        new_snap = old_snap ? snap_clone_locked(old_snap) : calloc(1, sizeof(*new_snap));
        view_snapshot_t *cvs = (new_snap && catalog_view_name) ? snapshot_find_view(new_snap, catalog_view_name) : NULL;
        zdir_t *cdir = cvs ? cvs->dir : NULL;
        int total_deleted = removed_count + coo_evicted_count;
        dplan_t pl;
        memset(&pl, 0, sizeof(pl));
        pl.vname = catalog_view_name;
        zdir_elem_t **new_els = calloc(added_count > 0 ? added_count : 1, sizeof(*new_els));
        size_t nels = 0;
        bool plan_ok = new_snap != NULL && new_els != NULL;
        if (plan_ok && !old_snap) atomic_init(&new_snap->reader_count, 0);
        if (plan_ok && cdir) {
            pl.dir = cdir;
            int64_t order = (int64_t)atomic_load_explicit(&cdir->live, memory_order_relaxed);
            for (int i = 0; plan_ok && i < added_count; i++) {
                zdir_elem_t *el = zdir_elem_new_owned(new_entries[i], 0, order++);
                if (!el) {
                    plan_ok = false;
                    break;
                }
                new_els[nels++] = el;                                         /* (the element has the entry's reference now) */
                plan_ok = dplan_push(&pl.add, &pl.nadd, &pl.capadd, el);
                /* the element of the same name that the member replaces (a DB zone that it hides) also leaves the tick list: it stays in the
                 * registry, hidden */
                zdir_elem_t *ex = plan_ok ? zdir_lookup(cdir, el->name) : NULL;
                if (ex && (ex->kind & ZDIR_K_STATIC))
                    syslog(LOG_WARNING, "[Catalog] member '%s' of '%s' replaces the zone of the same name in a zone { } block of view '%s': the member is served, "
                           "the configured zone is not (it is not listed or ticked either) until the next reconfiguration", el->name, catalog_entry_to_update->domain,
                           catalog_view_name ? catalog_view_name : "");
                if (ex) plan_ok = dplan_push(&pl.rem, &pl.nrem, &pl.caprem, ex);
            }
            for (int j = 0; plan_ok && j < total_deleted; j++) {
                const catalog_member_id_t *del = (j < removed_count) ? &removed_members[j] : &coo_evicted_members[j - removed_count];
                zdir_elem_t *ex = zdir_lookup(cdir, del->domain);
                zone_db_entry_t *en = zdir_entry(ex);
                if (en && en->is_catalog_member && strcmp(zone_entry_catalog_uid(en), del->unique_id) == 0 &&
                    !(j < removed_count && member_waits_for_zone_locked(old_snap, catalog_view_name, del->domain)))
                    plan_ok = dplan_push(&pl.rem, &pl.nrem, &pl.caprem, ex);
            }
            if (plan_ok && pl.nrem > 1) qsort(pl.rem, pl.nrem, sizeof(*pl.rem), cmp_ptr);
            /* D17-1: a catalog member that left uncovers the DB zone of its name, unless another entry has the name */
            for (int j = 0; plan_ok && j < removed_count; j++) {
                dbreg_zone_t *hz = dbreg_hidden_zone_locked(catalog_view_name, removed_members[j].domain, DBREG_SH_CATALOG);
                if (!hz) continue;
                zdir_elem_t *ex = zdir_lookup(cdir, hz->name);
                bool taken = ex && !(pl.nrem && ptr_in_sorted(pl.rem, pl.nrem, ex));
                for (size_t k = 0; k < nels && !taken; k++) taken = domain_names_match_ci(new_els[k]->name, hz->name);
                if (taken) continue;
                if (hz->kind & ZDIR_K_STORED) {                 /* (round 3: never in the index of the heap directory; back in the attach table, as in dplan_drop_members()) */
                    pl.nst_unhide++;
                    plan_ok = dplan_push(&pl.unhide, &pl.nunhide, &pl.capunhide, hz);
                } else {
                    plan_ok = dplan_push(&pl.add, &pl.nadd, &pl.capadd, hz) && dplan_push(&pl.unhide, &pl.nunhide, &pl.capunhide, hz);
                }
                if (plan_ok)
                    syslog(LOG_NOTICE, "[DB] zone %s (view '%s') is served from the DB again: the catalog member is gone", hz->name,
                           catalog_view_name);
            }
            plan_ok = plan_ok && dplan_finish(&pl);
        }
        if (!plan_ok) {                                 /* nothing was changed */
            dplan_free(&pl);
            for (size_t k = 0; k < nels; k++) zdir_elem_release(new_els[k]);
            for (int k = (int)nels; k < actual_added_count; k++) free_zone_db_entry(new_entries[k]);
            free(new_els);
            free(added_members); free(removed_members); free(coo_evicted_members); free(new_entries);
            free(coo_new);
            cat_ops_free(&cops);
            free_catalog_member_ids(new_desired_members, new_desired_count);
            abort_rebuild_snapshot(new_snap, "catalog plan");
            return NULL;
        }
        /* nothing can fail from here on: the CoO intentions, the hidden DB zones, the owners and groups of the members */
        cat_coo_apply(catalog_entry_to_update->domain, coo_new, coo_new_n);
        cat_ops_apply(&cops);
        free(coo_new);
        cat_ops_free(&cops);
        if (cdir) {
            if (added_count > 0 || total_deleted > 0) {
                g_rebuild_sets_changed = true;                /* a reload looks at the glue of dependents again */
                /* the tick does the same for a delta outside a reload: a member that left published nothing */
                if (total_deleted > 0) atomic_store_explicit(&g_glue_dirty, true, memory_order_release);
                if (total_deleted > 0) replica_name_free();
            }
            dplan_apply(&pl);
            dplan_free(&pl);
        } else {
            /* the catalog's view has no directory to put the members in: they are dropped (the old code had no view for them either) */
            for (int k = 0; k < actual_added_count; k++) free_zone_db_entry(new_entries[k]);
        }
        free(new_els);

        free(added_members);
        free(removed_members);
        free(coo_evicted_members);
        free(new_entries);

        if (catalog_entry_to_update) {
            // handled above
            zone_x_t *cx = zone_x_need(catalog_entry_to_update);
            if (cx) {
                if (cx->catalog_members) free_catalog_member_ids(cx->catalog_members, cx->catalog_member_count);
                cx->catalog_members = new_desired_members;
                cx->catalog_member_count = new_desired_count;
            } else {
                free_catalog_member_ids(new_desired_members, new_desired_count);
                members_lost = true;
            }
        }
    }

    /* in view order, so that a view that shares a zone finds the owner's entry in an earlier view whose directory is done; the tick
     * lists of the directories that were just built (the other modes share the old directories, tick lists included) */
    const view_config_t *cv = active_config ? active_config->views : NULL;
    for (size_t v = 0; active_config && !reused && v < new_snap->view_count; v++, cv = cv ? cv->next : NULL) {
        view_snapshot_t *vs = &new_snap->views[v];
        if (cv && cv->in_view_zones && !view_append_shared(new_snap, vs, cv)) {
            abort_rebuild_snapshot(new_snap, "shared entries");
            return NULL;
        }
        if (!zdir_tick_init(vs->dir)) {
            syslog(LOG_ERR, "[Core] Tick list allocation failed for view '%s', aborting snapshot rebuild", vs->name ? vs->name : "unknown");
            abort_rebuild_snapshot(new_snap, "tick list");
            return NULL;
        }
    }

    /* the zones that views share by in-view from the database (or a catalog) of an earlier view (D1a phase 2): names only, the lookup goes on in the owner's directory */
    if (active_config && !snapshot_build_ivdb(new_snap, active_config)) {
        abort_rebuild_snapshot(new_snap, "in-view names");
        return NULL;
    }

    /* the registry is the source of truth: what the ingest threads queued for the old snapshot is in (or out of) this
     * one already (full configuration mode); the catalog delta copies the old entries, so its queue stays valid */
    /* (a reused view copied the old entries, so what the ingest thread queued for them stays valid, as in the catalog delta;
     * dbreg_pending_drop_gone_locked() dropped the queues of the views that left the configuration) */
    if (active_config && !reused) dbreg_pending_drop_locked();
    if (active_config) {                                     /* (also when the views were copied: no set of zones changed, so the copies are the new configuration's) */
        new_snap->built_cfg = active_config;
        new_snap->built_gen = active_config->generation;
    }
    const bool applies = nz && nz->in_force;
    /* (a configuration that is in force, or comes into force now; not one that a test only builds zones from) */
    new_snap->cfg = !active_config ? (old_snap ? old_snap->cfg : NULL) : applies || acquire_config_snapshot() == active_config ? active_config : NULL;
    if (applies) {                                            /* (nothing can fail from here on) */
        nz->in_force(active_config, false);
        gates_set(nz, active_config);
    }
    /* (counted before the publish too: the GC of the secondaries' copies that looks at the count before it deletes one must not miss a zone that is served already, gc_delete()) */
    atomic_fetch_add_explicit(&g_zone_db_rebuild_gen, 1, memory_order_seq_cst);
    uint64_t retire_epoch = rcu_writer_publish(&g_zone_db_active, new_snap);
    if (applies) nz->in_force(active_config, true);           /* (after the snapshot: who reads the configuration alone has the old one a moment longer) */
    if (active_config) refused_sweep_locked();
    if (active_config)
        for (size_t v = 0; v < g_dbreg_nviews; v++) pin_charge_heap_view_locked(&g_dbreg_views[v], dbreg_active_dir_locked(g_dbreg_views[v].name) == NULL);
    atomic_fetch_add_explicit(&g_zone_db_rebuild_gen, 1, memory_order_release);   /* (after the publish: a reader of the generation that sees it count finds this snapshot or a later one) */
    if (catalog_order) {                                      /* 0.8 B3: (after the count: whoever sees the mark sees that the names it had before are those of an older snapshot) */
        zone_x_t *const cx = zone_x(catalog_entry_to_update);
        if (cx && !members_lost) atomic_store_explicit(&cx->catalog_made, catalog_order, memory_order_release);
        else atomic_store(&g_catalog_recheck, true);
    }
    if (active_config && g_secondary_shown) {                 /* (after the publish: the tick finds the catalog consumer in the snapshot) */
        g_secondary_shown = false;
        atomic_store_explicit(&g_catalog_recheck, true, memory_order_release);
    }
    if (active_config && !reused) {                           /* (round 3 review, Low 1: after the publication of the registry's elements that replaced them; the other modes keep the queue, as above) */
        const size_t nsold = sold_published_locked(retire_epoch);
        (void)nsold;
#ifdef KARIDNS_UNIT_TEST
        atomic_fetch_add_explicit(&g_dbreg_test_sold_rebuilt, nsold, memory_order_relaxed);
#endif
    }
    logev_post(LOGC_GENERAL, 2, NULL, 0, "[Core] zone snapshot published (%s, %zu view(s), epoch %llu)%s", !active_config ? "catalog change" : reused ? "views copied" : "views rebuilt",
               new_snap->view_count, (unsigned long long)retire_epoch, old_snap ? "; the one before goes to the garbage collector after a grace period" : "");
    if (old_snap) {
        old_snap->retire_epoch = retire_epoch;
        gc_retire_locked(old_snap);
    }
    pthread_mutex_unlock(&g_zone_db_rebuild_lock);

    /* 0.7 B2: the set of zones (the configured ones that came or went, the catalog members, the zones shared by in-view) is what the new snapshot says from here on.
     * The notice of zone_publish_ex() for a zone file that was read while the snapshot was built came before this publish, and a zone that left published
     * nothing; the alias thread is asked after the publish, so that its scan sees the snapshot.  A rebuild is a reconfiguration or a catalog change, not a
     * per-zone event, so the scan is asked for without looking for ALIAS records first. */
    alias_notify();

    /* 0.7 (secondary store 3.4, M4 d): the hook only asks the restore thread for a pass (the new secondaries' copies, the GC of the ones that left); nothing of the store is done here */
    {
        const xfr_store_ops_t *xo = atomic_load_explicit(&g_xfr_ops, memory_order_acquire);
        if (xo && xo->rebuilt) xo->rebuilt();
    }

    if (old_snap) gc_start_pending();

    return new_snap;
}

/* 0.7 M3, debug 1: why a primary zone's file is read again by a reload (the reasons for leaving it alone are INFO lines of the caller) */
static void zone_file_said(const zone_db_entry_t *entry, const zone_config_t *z, bool skip_unchanged) {
    logev_post(LOGC_ZONELOAD, 1, NULL, 0, "[Zone] zone '%s' (view '%s'): reading '%s' again: %s", entry->domain, zone_vname(entry), z->file,
               !skip_unchanged ? "a full reload reads every zone file" : zone_xr(entry)->last_loaded_mtime == 0 ? "it was not loaded from a file before"
               : "the file's mtime or size changed (or stat() failed)");
}

int rebuild_zone_db_from_config(server_config_t *config, bool skip_unchanged) {
    return rebuild_zone_db_from_config_ext(config, skip_unchanged, NULL, 0);
}

/* 戻り値: 読み込みに失敗したプライマリゾーンの数 (D-13)。スナップショットを作れなければ -1。
 * failed が NULL でなければ、失敗したゾーン名を ", " 区切りで入れる (入りきらなければ "..." で終える) */
int rebuild_zone_db_from_config_ext(server_config_t *config, bool skip_unchanged, char *failed, size_t failed_sz) {
    return rebuild_zone_db_in_force(config, skip_unchanged, failed, failed_sz, NULL, false);
}

int rebuild_zone_db_in_force(server_config_t *config, bool skip_unchanged, char *failed, size_t failed_sz, config_in_force_t in_force, bool rules_change) {
    int nfailed = 0;
    if (failed && failed_sz > 0) failed[0] = '\0';
    /* 新しいエントリはスナップショットを作るときに読み込む。読み込めたものを下で 2 度読まない */
    uint64_t first_new_id = atomic_load_explicit(&g_zone_entry_id, memory_order_relaxed);
    new_zones_t nz = { .in_force = in_force, .before = in_force ? acquire_config_snapshot() : NULL };
    if (in_force) t_config_next = config;                     /* (what this thread builds is built for the new one) */
    new_zones_read(config, &nz);
    if (in_force && rules_change) nfailed = stay_zones_read(config, skip_unchanged, &nz, failed, failed_sz);
    if (in_force) rx_zones_make(config, &nz);
    catalogs_leave(&nz, false);
    zone_db_snapshot_t *new_snap = rebuild_snapshot(config, NULL, NULL, NULL, NULL, 0, &nz, 0);
    t_config_next = NULL;
    new_zones_free(&nz);
    if (!new_snap) catalogs_leave(&nz, true);
    gates_done(&nz, config, new_snap != NULL);
    if (!new_snap) {
        pthread_mutex_lock(&g_zone_db_rebuild_lock);
        g_dbreg_force_full = true;                            /* (a catalog member may have been kept for this configuration, member_waits_for_zone_locked(): the next rebuild makes the views, it does not copy them) */
        pthread_mutex_unlock(&g_zone_db_rebuild_lock);
        syslog(LOG_ERR, "[Core] Failed to rebuild zone DB snapshot from config due to allocation failure. Reload aborted.");
        return -1;
    }

    size_t since_retire = 0;
    for (view_config_t *v = config->views; v; v = v->next) {
        for (zone_config_t *z = v->zones; z; z = z->next) {
            zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
            if (snap) {
                zone_db_entry_t *entry = snapshot_get_zone_in_view(snap, v->name, z->domain);
                if (entry && zone_is_primary_file(z)) {
                    if (entry->id > first_new_id && atomic_load_explicit(&entry->publish_order, memory_order_seq_cst) != 0) {
                        /* この再構築で作って読み込み済み */
                    } else if (in_force && zone_xr(entry)->read_gen == (uint32_t)config->generation) {
                        /* (read before the configuration came into force) */
                    } else if (!zone_file_is_due(entry, z, skip_unchanged)) {
                    } else if (reload_master_zone(entry, z) != RELOAD_OK) {
                        nfailed++;
                        failed_zone_note(failed, failed_sz, z->domain);
                    } else if (++since_retire >= 1024) {
                        /* S2: 古い版をまとめて解放する (全ゾーンの 2 版分を同時に持たない) */
                        zone_retire_process(true);
                        since_retire = 0;
                    }
                }
                release_zone_snapshot(snap);
            }
        }
    }

    for (view_config_t *v = config->views; v; v = v->next) {
        for (zone_config_t *z = v->zones; z; z = z->next) {
            const bool primary = z->type && (strcmp(z->type, "master") == 0 || strcmp(z->type, "primary") == 0);
            if (z->is_catalog && z->type && (z->file || !primary)) {
                zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
                if (snap) {
                    zone_db_entry_t *entry = snapshot_get_zone_in_view(snap, v->name, z->domain);
                    /* (a secondary one: when nobody has made the members of its version yet, because that came from the file, or it is a catalog zone only now) */
                    if (entry && (primary || atomic_load_explicit(&entry->publish_order, memory_order_seq_cst) != atomic_load_explicit(&zone_xr(entry)->catalog_made, memory_order_acquire))) {
                        catalog_process_membership(entry, z, v->name);
                    }
                    release_zone_snapshot(snap);
                }
            }
        }
    }

    /* S2: 兄弟ゾーンのアドレスを使うグルーを作り直す。以前は全ゾーンの arena を複製して prelink し
     * 直していた (Pass 2)。今は兄弟ゾーンが後から読み込まれた・変わった・増減したゾーンだけ、
     * グルーだけを差し替える。ゾーンの増減は公開を伴わないので、増減があった再構築の後は必ず調べる
     * (旧 view をそのまま引き継いだ reload は増減がなく、公開は g_glue_dirty を立てる)。 */
    zone_glue_refresh_dependents(g_rebuild_sets_changed);
    zone_retire_process(true);
    return nfailed;
}

void zone_arena_clear_data_pools(zone_arena_t *arena) {
  if (!arena) return;
  free(arena->image);
  arena->image = NULL;
  free(arena->glue);
  arena->glue = NULL;
  for (int i = 0; i < arena->data_pool_count; i++) {
    if (arena->data_pools[i]) {
      free(arena->data_pools[i]);
      arena->data_pools[i] = NULL;
    }
  }
  zone_arena_free_sorted_indexes(arena);
  if (arena->locations) {
    free(arena->locations);
    arena->locations = NULL;
    arena->location_count = 0;
  }
  if (arena->bind_location_tags) {
    free_ecs_tags_array(arena->bind_location_tags, arena->bind_location_tag_count);
    arena->bind_location_tags = NULL;
    arena->bind_location_tag_count = 0;
  }
  if (arena->bind_ecs_tags) {
    free_ecs_tags_array(arena->bind_ecs_tags, arena->bind_ecs_tag_count);
    arena->bind_ecs_tags = NULL;
    arena->bind_ecs_tag_count = 0;
  }
  if (arena->bind_ecs_trusted_resolvers) {
    for (int i = 0; i < arena->bind_ecs_trusted_resolver_count; i++) {
      free(arena->bind_ecs_trusted_resolvers[i]);
    }
    free(arena->bind_ecs_trusted_resolvers);
    arena->bind_ecs_trusted_resolvers = NULL;
    arena->bind_ecs_trusted_resolver_count = 0;
  }
  if (arena->bind_ecs_trusted_resolvers_parsed) {
    free(arena->bind_ecs_trusted_resolvers_parsed);
    arena->bind_ecs_trusted_resolvers_parsed = NULL;
  }
  arena->rcache_ok = false;
  atomic_store_explicit(&arena->generation, 0, memory_order_relaxed);
  arena->count = 0;
  arena->data_pool_count = 0;
  arena->pool_bytes = 0;
  arena->current_pool_cap = 0;
  arena->current_pool_idx = 0;
}

/* S5 B-2: 公開済みのイメージ src->image から dst に builder を作る (UPDATE と IXFR で、公開済みのゾーンに差分を当てる前の
 * 複製の代わり)。dst は空にしてからイメージを zone_image_thaw() する: レコードはファイルの順、索引も作ってある。
 * 0 = 成功。失敗したら dst は空にする。 */
int thaw_zone_arena(const zone_version_t *src, zone_arena_t *dst) {
  zone_arena_clear_data_pools(dst);
  if (!src || !src->image) return -1;
  if (zone_image_thaw(src->image, dst) != 0) {
    zone_arena_clear_data_pools(dst);
    return -1;
  }
  return 0;
}
