/*
 * dns_xfr_store.c - the secondaries keep what they transferred in the zone store (0.7; see dns_xfr_store.h).
 */
#include "dns_xfr_store.h"

#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include "dns_thread_name.h"
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#include "dns_catalog_zone.h"
#include "dns_db_ingest.h"
#include "dns_db_store.h"
#include "dns_epoch_rcu.h"
#include "dns_log.h"
#include "dns_said_once.h"
#include "dns_server_internal.h"
#include "dns_snapshot_rcu.h"
#include "dns_long_work.h"
#include "dns_utils.h"
#include "dns_zone_image.h"
#include "dns_zone_parser.h"

#define XFR_RESTORE_NET_MS   30000      /* R2': no progress of the restore thread for this long while entries wait: the tick gives up on them */
/* TEST ONLY (karidns-evict and the coverage build, make evict; -DKARIDNS_TEST_EVICT, never a production build): the knobs of tests/run_secondary_store_test.sh, read from the environment
 * once at the core start.  Not in the release binary: it does not read these variables, and a server that is started with them set does nothing different. */
#define XFR_SLICE_ZONES      64         /* W11: the restore works in slices (it is not the ticker) */
#define XFR_EVENTS_PER_MIN   20         /* D9: per-zone event lines a minute at most; the rest go into the next summary */
#define XFR_SUMMARY_ABOVE    20         /* D9: more expired zones than this: one summary line instead of the per-zone hourly lines */
#define XFR_HOURLY_S         3600

static void progress_stamp(void) { atomic_store_explicit(&g_xfr_restore_progress_ms, dns_mono_ms(), memory_order_release); }

/* the zone ids of the reserved view: a bitmap (zone ids are dense), maintained by the puts and deletes of this module; built by one store_iter() at the start (W7) */
typedef struct { uint64_t *w; size_t nw; } zbits_t;

/* The copy of a secondary is written, or looked at and deleted, by one thread at a time: never a write between the look and the delete, or between the look whether the entry is still the zone's and
 * its write.  64 locks, by the hash of the key: a write waits for the journal, and the other secondaries must not wait with it.  A thread holds one of them at most;
 * inside it: the registry's lock, the store's, mu. */
#define COPY_LOCKS 64
typedef struct late late_t;

static struct {
  _Atomic(store_t *) st;
  _Atomic int vid;
  pthread_t thr;
  bool thr_started;
  pthread_mutex_t mu;
  pthread_mutex_t copy_mu[COPY_LOCKS];                /* (copy_lock()) */
  pthread_cond_t cv;
  uint64_t req_gen, done_gen;
  bool stop, first_done, quarantined;
  bool repl_known;                                    /* 0.8 B3: the copies of the zones of the feeds have their entries, or there are none */
  _Atomic bool repl_any;                              /* ... zs_build() has seen records of them */
  _Atomic bool sweep_want;                            /* ... repl_sweep() waits for the checkpoint of the start: the pass after it */
  _Atomic bool repl_room;                             /* ... xfr_store_replica_room() */
  _Atomic uint64_t repl_gen;                          /* ... the configuration that the copies of the start were read for */
  xfr_repl_sub_t *repl_sub;                           /* ... the records of the feeds, xfr_store_replica_subs() */
  size_t n_repl_sub;
  int64_t t0_ms;
  pthread_mutex_t zmu;
  zbits_t zs;
  _Atomic bool zs_built;
  _Atomic uint64_t zs_n;                              /* the ids in zs: the copies in the reserved view */
  _Atomic bool zs_lost;                               /* an id found no memory: zs_n is too small from then on */
  _Atomic uint32_t putting;                           /* the copies that are being written: in the index of the store, maybe, and not in zs yet */
#ifdef KARIDNS_TEST_EVICT
  /* the test knobs (KARIDNS_TEST_XFR_PUT_FAIL: the next n appends of an image find no room (test_append_fault()); KARIDNS_TEST_XFR_RX_CAP: the cap on received settings texts; _KILL_BEFORE_PUT: the zone ('1' = any) whose put is preceded by a SIGKILL; _STALE_LOG_INTERVAL: the seconds between
   * the still-expired lines; _RESTORE_HOLD_MS: the restore thread waits this long before its first pass, without progress; _RESTORE_NET_MS: the safety net's 30 s) */
  _Atomic long put_fail;
  char kill_zone[256];
  unsigned log_interval;
  unsigned hold_ms, net_ms;
#endif
  _Atomic int64_t nospc_logged_ms, unstorable_logged;
  _Atomic int64_t unbulk_logged_ms;                   /* 0.7: the last line about a write put off for the end of an unlogged fill (xs_unbulk()) */
  _Atomic bool retry_want;                            /* ... a write was put off: the restore thread makes a pass once the end is on disk */
  _Atomic bool retry_pace;                            /* ... a put off write found a transfer running (is_transferring): the next pass waits a second (pass_run()) */
  _Atomic uint64_t put_off;                           /* the writes put off so */
  _Atomic bool off_said;                              /* 0.8: ... since the thread of the feeds was told last that there is a pass to make (xfr_store_replica_room()): it would be up to a minute later */
  _Atomic int64_t del_at_ms;                          /* a delete of a copy failed: the next pass because of it (0: none) */
  _Atomic uint32_t del_fails;                         /* ... the passes in a row that were asked for so (0 again after a pass in which none failed) */
  _Atomic bool del_failed;                            /* ... one failed since the last pass began */
  late_t *late;                                       /* 0.8: (mu) what the restore decided about copies while nothing could be written, late_add() */
  zbits_t late_ids;                                   /* ... (mu) what waits there: zid * 2, + 1: it is deleted */
  /* the start's figures */
  _Atomic uint64_t s_restored, s_expired, s_file, s_none;
  /* counters */
  _Atomic uint64_t puts, puts_uptodate, put_nospc, put_errors, state_writes, state_stale, state_skipped, orphans_deleted, unstorable;
  _Atomic uint64_t restored, restored_expired, file_won, restore_bad, restore_identity, restore_ms, restore_timeouts, gc_deleted;
  /* D9 */
  _Atomic uint64_t stale_capped, expire_events, expired_zones;
  /* P3 (R3): the restore jobs of the `d` copies the start gave the ingest thread, the ones that ran; dbj_hold: one could not be given (the `d` copies are kept this run) */
  _Atomic uint64_t dbj_posted, dbj_done;
  _Atomic bool dbj_hold;
  _Atomic bool db_known;                              /* 0.8: every secondary and catalog consumer of the database is registered, or refused (xfr_store_db_known()) */
  uint32_t *held;                                     /* (the restore thread's) the tags of the views that said "database none;" at the start: their `d` copies are restored when the line is gone, db_start_scan() */
  size_t n_held;
  /* P4 (R1): restores that put the settings of the primary in force again; restores whose settings were not kept, or are not in settings.dat any more (the whole zone is asked for) */
  _Atomic uint64_t rx_restored, rx_lost;
  /* the expired zones of the tick's last walk: answered from stale data, answered SERVFAIL (karictl status) */
  _Atomic uint64_t expired_stale, expired_servfail;
  /* #203 review (R2'): the time the item the restore thread works on may take beyond the 30 s (a big image is read and checked in one step) */
  _Atomic int64_t item_allow_ms;
} X = { .mu = PTHREAD_MUTEX_INITIALIZER, .copy_mu = { [0 ... COPY_LOCKS - 1] = PTHREAD_MUTEX_INITIALIZER }, .cv = PTHREAD_COND_INITIALIZER, .zmu = PTHREAD_MUTEX_INITIALIZER, .vid = -1 };

#ifdef KARIDNS_UNIT_TEST
void (*_Atomic xfr_store_test_restore_hook)(zone_db_entry_t *e);
const char *_Atomic xfr_store_test_read_enomem;
void xfr_store_test_item_allow(int64_t ms) { atomic_store_explicit(&X.item_allow_ms, ms, memory_order_relaxed); }
void (*_Atomic xfr_store_test_pass_hook)(void);
void (*_Atomic xfr_store_test_gc_hook)(const char *key);                            /* (before each delete of a copy, and each look at one of a database secondary) */
extern void (*_Atomic db_ingest_test_handover_done_hook)(zone_db_entry_t *ne);      /* (dns_db_ingest.c) */
_Atomic int xfr_store_test_put_fail;
_Atomic uint64_t xfr_store_test_stored_looks, xfr_store_test_gone_asks;
#endif

static uint64_t key_hash(const char *k, size_t n) {
  uint64_t h = 0xcbf29ce484222325ull;
  for (size_t i = 0; i < n; i++) { h ^= (uint8_t)k[i]; h *= 0x100000001b3ull; }
  return h ? h : 1;
}
static pthread_mutex_t *copy_lock_of(const char *key, size_t klen) { return &X.copy_mu[key_hash(key, klen) % COPY_LOCKS]; }
static pthread_mutex_t *copy_lock(const char *key, size_t klen) {
  pthread_mutex_t *const m = copy_lock_of(key, klen);
  pthread_mutex_lock(m);
  return m;
}

int xfr_store_vid(void) { return atomic_load_explicit(&X.vid, memory_order_acquire); }
bool xfr_store_active(void) { return atomic_load_explicit(&g_xfr_store_mode, memory_order_acquire) == XFRM_ACTIVE; }

/* 2.2: two configured views whose names have one tag (CRC-32C of the lowercased name) would share keys: the later one's zones are not persisted (a WARNING at the check).  The set holds a
 * 64-bit hash of each such view's lowercased name (0 = empty slot); the transfer and restore threads read it without a lock, the check (the restore thread's pass) is its only writer. */
#define XFR_NOKEY_MAX 64
static _Atomic uint64_t g_nokey[XFR_NOKEY_MAX];
static uint64_t view_hash(const char *v) {
  uint64_t h = 0xcbf29ce484222325ull;
  for (const char *p = v ? v : ""; *p; p++) { h ^= (uint8_t)(*p >= 'A' && *p <= 'Z' ? *p + 32 : *p); h *= 0x100000001b3ull; }
  return h ? h : 1;
}
static bool view_nokey(const char *view) {
  const uint64_t h = view_hash(view);
  for (int i = 0; i < XFR_NOKEY_MAX; i++)
    if (atomic_load_explicit(&g_nokey[i], memory_order_acquire) == h) return true;
  return false;
}

int xfr_store_config_check(const server_config_t *cfg) {
  uint64_t want[XFR_NOKEY_MAX];
  int nw = 0;
  for (const view_config_t *v = cfg ? cfg->views : NULL; v; v = v->next) {
    if (!v->name) continue;
    const uint32_t tag = xfr_view_tag(v->name);
    for (const view_config_t *u = cfg->views; u != v; u = u->next) {      /* (an earlier view of the same tag keeps the key; this one does not) */
      if (!u->name || xfr_view_tag(u->name) != tag || strcasecmp(u->name, v->name) == 0) continue;
      const uint64_t h = view_hash(v->name);
      bool dup = false;
      for (int i = 0; i < nw; i++) dup = dup || want[i] == h;
      if (dup) break;
      if (nw == XFR_NOKEY_MAX) {
        syslog(LOG_ERR, "[Store] more than %d views share a store tag with an earlier view: the copies of the secondary zones of view '%s' are not told apart by the key (their identity still keeps them from being used by the wrong zone)", XFR_NOKEY_MAX, v->name);
        break;
      }
      if (!view_nokey(v->name))
        syslog(LOG_WARNING, "[Store] the views '%s' and '%s' map to the same store tag %08x (CRC-32C of the view name): the secondary zones of view '%s' are kept in memory only; rename one of the views", u->name, v->name, tag, v->name);
      want[nw++] = h;
      break;
    }
  }
  /* the new set is made visible before the old one is taken away (a reader never sees a view that stays flagged as clear) */
  for (int i = 0; i < nw; i++) {
    bool in = false;
    int freei = -1;
    for (int j = 0; j < XFR_NOKEY_MAX; j++) {
      const uint64_t g = atomic_load_explicit(&g_nokey[j], memory_order_relaxed);
      if (g == want[i]) in = true;
      if (g == 0 && freei < 0) freei = j;
    }
    if (!in && freei >= 0) atomic_store_explicit(&g_nokey[freei], want[i], memory_order_release);
  }
  for (int j = 0; j < XFR_NOKEY_MAX; j++) {
    const uint64_t g = atomic_load_explicit(&g_nokey[j], memory_order_relaxed);
    bool keep = false;
    for (int i = 0; i < nw; i++) keep = keep || want[i] == g;
    if (g && !keep) atomic_store_explicit(&g_nokey[j], 0, memory_order_release);
  }
  return nw;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* text helpers (no time zone data: the Backend is in capability mode)                                            */
/* ------------------------------------------------------------------------------------------------------------- */

static void fmt_utc(time_t t, char *out, size_t cap) {
  if (t <= 0) {
    snprintf(out, cap, "never");
    return;
  }
  int64_t days = (int64_t)t / 86400, secs = (int64_t)t % 86400;
  /* civil from days (H. Hinnant's algorithm): no gmtime(), which may look for a zoneinfo file */
  int64_t z = days + 719468, era = (z >= 0 ? z : z - 146096) / 146097;
  int64_t doe = z - era * 146097, yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  int64_t y = yoe + era * 400, doy = doe - (365 * yoe + yoe / 4 - yoe / 100), mp = (5 * doy + 2) / 153;
  int64_t d = doy - (153 * mp + 2) / 5 + 1, m = mp < 10 ? mp + 3 : mp - 9;
  if (m <= 2) y++;
  snprintf(out, cap, "%04lld-%02lld-%02lldT%02lld:%02lld:%02lldZ", (long long)y, (long long)m, (long long)d, (long long)(secs / 3600), (long long)(secs / 60 % 60),
           (long long)(secs % 60));
}
static void fmt_dur(int64_t s, char *out, size_t cap) {
  if (s < 0) s = 0;
  if (s >= 86400) snprintf(out, cap, "%lldd%lldh", (long long)(s / 86400), (long long)(s % 86400 / 3600));
  else if (s >= 3600) snprintf(out, cap, "%lldh%lldm", (long long)(s / 3600), (long long)(s % 3600 / 60));
  else if (s >= 60) snprintf(out, cap, "%lldm%llds", (long long)(s / 60), (long long)(s % 60));
  else snprintf(out, cap, "%llds", (long long)s);
}

/* ------------------------------------------------------------------------------------------------------------- */
/* the zone id set                                                                                                 */
/* ------------------------------------------------------------------------------------------------------------- */

static void zs_add(uint32_t zid) {
  if (zid == STORE_NONE) return;
  pthread_mutex_lock(&X.zmu);
  const size_t w = zid / 64;
  if (w >= X.zs.nw) {
    size_t nw = X.zs.nw ? X.zs.nw : 16;
    while (nw <= w) nw *= 2;
    uint64_t *n = realloc(X.zs.w, nw * sizeof(*n));
    if (!n) {                                         /* (no memory: the GC does not know the copy; a later start's scan finds it) */
      atomic_store_explicit(&X.zs_lost, true, memory_order_release);
      pthread_mutex_unlock(&X.zmu);
      return;
    }
    memset(n + X.zs.nw, 0, (nw - X.zs.nw) * sizeof(*n));
    X.zs.w = n;
    X.zs.nw = nw;
  }
  const uint64_t bit = 1ull << (zid % 64);
  if (!(X.zs.w[w] & bit)) {
    X.zs.w[w] |= bit;
    atomic_fetch_add(&X.zs_n, 1);
  }
  pthread_mutex_unlock(&X.zmu);
}
#ifdef KARIDNS_UNIT_TEST
void xfr_store_test_zs_add(uint32_t zid) { zs_add(zid); }      /* (a copy that a test wrote itself: as the scan of a start) */
#endif
static bool zs_del(uint32_t zid) {                       /* true: it was in the set */
  if (zid == STORE_NONE) return false;
  const uint64_t bit = 1ull << (zid % 64);
  pthread_mutex_lock(&X.zmu);
  const bool was = zid / 64 < X.zs.nw && (X.zs.w[zid / 64] & bit);
  if (was) {
    X.zs.w[zid / 64] &= ~bit;
    atomic_fetch_sub(&X.zs_n, 1);
  }
  pthread_mutex_unlock(&X.zmu);
  return was;
}
/* false: no copy is in the reserved view, so none has to be looked for (a first fill of millions of primaries).  A copy that is being written counts from before its write; what the start found is known once the set
 * is built */
static bool zs_any(void) {
  if (!atomic_load_explicit(&X.zs_built, memory_order_acquire) || atomic_load_explicit(&X.zs_lost, memory_order_acquire)) return true;
  if (atomic_load(&X.putting) != 0) return true;         /* (looked at first: a write that ended before this is in zs_n) */
  return atomic_load(&X.zs_n) != 0;
}
/* a copy of the set (the GC walks it without the mutex) */
static bool zs_copy(zbits_t *out) {
  pthread_mutex_lock(&X.zmu);
  out->nw = X.zs.nw;
  out->w = out->nw ? malloc(out->nw * sizeof(uint64_t)) : NULL;
  if (out->w) memcpy(out->w, X.zs.w, out->nw * sizeof(uint64_t));
  pthread_mutex_unlock(&X.zmu);
  return out->nw == 0 || out->w != NULL;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* what a secondary entry is to the store                                                                          */
/* ------------------------------------------------------------------------------------------------------------- */

typedef struct {
  int kind;
  char key[XFR_KEY_MAX + 1];
  int klen;
  uint64_t identity;
  uint32_t primaries;
  bool has_file;
  xfr_eff_t eff;
  uint32_t view_tag;
  bool db;                                            /* a database secondary or catalog consumer (kind 4 / 5, P3) */
  int64_t sid;                                        /* ... the domains.id of its row (0: not of the database) */
  uint32_t settings;                                  /* ... the id of its settings in settings.dat (2.1: the record's settings), set by the writes after a refresh, outside the read section */
  bool still;                                         /* a write of XFR_K_REPLICA: XFR_SF_STILL */
} xinfo_t;

static void note_unstorable(const zone_db_entry_t *e, const char *why) {
  atomic_fetch_add_explicit(&X.unstorable, 1, memory_order_relaxed);
  if (!atomic_exchange_explicit(&X.unstorable_logged, 1, memory_order_relaxed))
    syslog(LOG_NOTICE, "[Store] secondary zone '%s' (view '%s') is not kept in the zone store: %s (it is kept in memory only, as before; xfr.unstorable)", e->domain, zone_vname(e), why);
}

static uint32_t primary_add(uint32_t pd, const server_config_t *cfg, const char *ip, int port, const char *key, const peer_via_t *via) {
  if (!ip) return pd;
  const bool tls = via && via->way == PEER_TLS;
  return xfr_primaries_add(pd, ip, port, key, tls ? via->tls : NULL, tls ? (int)tls_verify_of(cfg, via->tls) : 0);
}

/* The key, the identity and the primaries digest of the entry, from the configuration in force.  Inside an RCU read section (the configuration and the snapshot are
 * read).  false: not a zone this module stores (no name the store can hold; a database secondary whose domains.id is not known yet). */
static bool entry_info(zone_db_entry_t *e, const server_config_t *cfg, zone_db_snapshot_t *snap, xinfo_t *xi) {
  memset(xi, 0, sizeof(*xi));
  if (!e || !e->is_secondary) return false;
  const char *view = zone_vname(e);
  if (view_nokey(view)) return false;                  /* (2.2: the view's tag is another view's: not persisted; the WARNING is the config check's) */
  if (e->source == ZONE_SRC_REPLICA) {
    const char *const feed = atomic_load_explicit(&zone_xr(e)->replica_feed, memory_order_acquire);
    const replicate_t *const r = zone_entry_replicate(cfg, e);
    xi->kind = XFR_K_REPLICA;
    xi->view_tag = xfr_view_tag(view);
    xfr_opts_effective(cfg, r ? r->zone : NULL, view, &xi->eff);
    xi->identity = feed ? xfr_identity(XFR_K_REPLICA, e->domain, view, feed, 0) : 0;      /* (0: a copy whose feed nobody knows any more) */
    xi->klen = xfr_key_make(view, XFR_K_REPLICA, e->domain, xi->key, sizeof(xi->key));
    return xi->klen >= 0;                              /* (a name longer than 245 octets: xfr_store_replica_put() says it) */
  }
  if (e->source == ZONE_SRC_DB) {
    /* P3 (3.3): a database secondary (SLAVE, kind 4) or catalog consumer (CONSUMER, kind 5).  Its kind is the one of its own settings block (dbcfg; the received settings of B8t-2 do not make a
     * zone a catalog), its identity has the domains.id of its row (R1: the record's source id stays 0), its primaries are those the transfer asks (zone_entry_config(): dbcfg, or rxcfg) */
    const zone_config_t *dc = atomic_load_explicit(&e->dbcfg, memory_order_acquire);
    const zone_x_t *dx = zone_x(e);
    const int64_t sid = dx ? atomic_load_explicit(&((zone_x_t *)dx)->xfr_db_sid, memory_order_acquire) : 0;
    if (!dc || sid == 0) return false;                 /* (an entry the ingest thread has not given its domain id: not stored until it has, the next refresh) */
    if (!db_store_name_ok(e->domain)) {                /* (W12: the root zone and the names the store cannot name in a database view live in the heap directory only, un_apply()) */
      note_unstorable(e, "the zone store cannot name it in a database view");
      return false;
    }
    const zone_config_t *tcfg = zone_entry_config((server_config_t *)cfg, e);
    xi->db = true;
    xi->sid = sid;
    xi->kind = dc->is_catalog ? XFR_K_DB_CONSUMER : XFR_K_DB_SLAVE;
    xi->view_tag = xfr_view_tag(view);
    uint32_t pd = 0;
    if (tcfg) {
      const zone_ext_t *x = zext(tcfg);
      for (int i = 0; i < x->masters_count; i++)
        pd = primary_add(pd, cfg, x->masters[i].ip, x->masters[i].port, x->masters[i].key, &x->masters[i].via);
      pd = primary_add(pd, cfg, "", 0, x->tsig_key, NULL);
    }
    xi->primaries = pd;
    xfr_opts_effective(cfg, tcfg, view, &xi->eff);
    xi->identity = xfr_identity(xi->kind, e->domain, view, NULL, sid);
    xi->klen = xfr_key_make(view, xi->kind, e->domain, xi->key, sizeof(xi->key));
    if (xi->klen < 0) {
      note_unstorable(e, "its name is longer than 245 octets");
      return false;
    }
    return true;
  }
  const zone_config_t *zcfg = e->is_catalog_member ? NULL : zone_entry_config((server_config_t *)cfg, e);
  xi->kind = e->is_catalog_member ? XFR_K_MEMBER : (zcfg && zcfg->is_catalog) ? XFR_K_CATALOG : XFR_K_CONFIG;
  xi->has_file = zcfg && zcfg->file;
  xi->view_tag = xfr_view_tag(view);
  /* the primaries the transfer asks (xfr_build_primaries(): a member takes its catalog zone's) */
  const zone_config_t *mcfg = zcfg;
  if (e->is_catalog_member) {
    const char *owner = zone_xr(e)->owning_catalog_domain;
    view_snapshot_t *vs = owner && snap ? snapshot_find_view(snap, view) : NULL;
    zone_db_entry_t *cat = vs ? find_zone_in_view(vs, owner) : NULL;
    const zone_config_t *cc = cat ? zone_entry_config((server_config_t *)cfg, cat) : NULL;
    if (cc && zext(cc)->masters_count > 0) mcfg = cc;
  }
  uint32_t pd = 0;
  if (mcfg) {
    const zone_ext_t *x = zext(mcfg);
    for (int i = 0; i < x->masters_count; i++)
      pd = primary_add(pd, cfg, x->masters[i].ip, x->masters[i].port, x->masters[i].key, &x->masters[i].via);
    pd = primary_add(pd, cfg, "", 0, x->tsig_key, NULL);
  } else if (zone_xr(e)->catalog_master) {
    const catalog_master_t *cm = zone_xr(e)->catalog_master;
    pd = primary_add(pd, cfg, cm->ip, cm->port, cm->key, &cm->via);
    pd = primary_add(pd, cfg, "", 0, cm->zone_key, NULL);
  }
  xi->primaries = pd;
  xfr_opts_effective(cfg, mcfg, view, &xi->eff);
  xi->identity = xfr_identity(xi->kind, e->domain, view, zone_entry_catalog_uid(e), 0);
  xi->klen = xfr_key_make(view, xi->kind, e->domain, xi->key, sizeof(xi->key));
  if (xi->klen < 0) {
    note_unstorable(e, "its name is longer than 245 octets");
    return false;
  }
  return true;
}

/* the same with the section and the snapshots taken here */
static bool entry_info_now(zone_db_entry_t *e, xinfo_t *xi) {
  rcu_aux_read_lock();
  server_config_t *cfg = acquire_config_snapshot();
  zone_db_snapshot_t *snap = acquire_zone_snapshot();
  const bool ok = entry_info(e, cfg, snap, xi);
  release_config_snapshot(cfg);
  rcu_aux_read_unlock();
  return ok;
}

/* M6: is the entry still the one the snapshot has for its view and zone?  A database secondary: the one the registry has (it is registered before the snapshot shows it; 3.1) */
static bool entry_current(zone_db_entry_t *e) {
  if (e->source == ZONE_SRC_DB) return dbreg_lookup_entry(zone_vname(e), e->domain) == e;     /* (compared, never dereferenced) */
  rcu_aux_read_lock();
  zone_db_snapshot_t *snap = acquire_zone_snapshot();
  view_snapshot_t *vs = snap ? snapshot_find_view(snap, zone_vname(e)) : NULL;
  const bool cur = vs && find_zone_exact_in_view(vs, e->domain) == e;
  rcu_aux_read_unlock();
  return cur;
}

static int rec_get(store_t *st, uint16_t vid, const xinfo_t *xi, store_zone_t *z) {
  store_read_lock();
  const uint32_t zid = store_find(st, vid, xi->key, (size_t)xi->klen);
  const int r = zid == STORE_NONE ? -ENOENT : store_zone_get(st, zid, z);
  store_read_unlock();
  return r;
}

/* 0.7: a write of a copy is made durable as any other (the journal).  During an unlogged first fill of the store (store_bulk_begin(), which a configuration with secondaries does not begin) or before
 * its end is on disk, a copy written would be acknowledged and lost to the last bulk checkpoint on a crash: the write is put off (-EAGAIN), the end of the fill is asked for (the store's checkpoint
 * thread makes it; this thread does not wait), and the restore thread makes a pass once it is on disk (restore_thread(): the refreshes put off are written then, pass_run()).  The zone in memory
 * is served all the while; only its copy waits.  One line a minute at most. */
/* 0.8: the same until the checkpoint of the start is over (store_start_pending()): the restore thread and the transfers do not wait for it */
static bool writes_off(const store_t *st) { return store_start_pending(st) || store_bulk_pending(st); }
static void retry_ask(void) {
  if (!atomic_exchange_explicit(&X.retry_want, true, memory_order_acq_rel)) {       /* (the restore thread looks at it every second from now; X.mu is never held around a store write) */
    pthread_mutex_lock(&X.mu);
    pthread_cond_broadcast(&X.cv);
    pthread_mutex_unlock(&X.mu);
  }
}
static int xs_unbulk(store_t *st) {
  const bool start = store_start_pending(st);
  if (!start && !store_bulk_pending(st)) return 0;
  if (!start) (void)store_bulk_end(st, 0);
  atomic_fetch_add_explicit(&X.put_off, 1, memory_order_relaxed);
  atomic_store_explicit(&X.off_said, true, memory_order_release);
  retry_ask();
  if (!start && dns_said_once_per(&X.unbulk_logged_ms, dns_mono_ms(), 60000))
    syslog(LOG_NOTICE, "[Store] the copies of secondary zones are stored once the end of the unlogged fill of the store is on disk (%" PRIu64 " write(s) put off so far); the zones are served meanwhile",
           atomic_load_explicit(&X.put_off, memory_order_relaxed));
  return -EAGAIN;
}

#ifdef KARIDNS_UNIT_TEST
_Atomic int xfr_store_test_del_fail;                  /* so many of the next deletes of a record of this module fail */
#define XFR_DEL_FAIL() (atomic_load_explicit(&xfr_store_test_del_fail, memory_order_relaxed) > 0 && atomic_fetch_sub_explicit(&xfr_store_test_del_fail, 1, memory_order_relaxed) > 0)
#else
#define XFR_DEL_FAIL() false
#endif
#define XFR_DEL_RETRY_MAX_MS 60000
/* a copy goes.  A delete that fails is made again by the GC, in a pass of its own 1, 2, 4 ... 60 seconds later (restore_thread()); one that is put off for the end of an unlogged fill, in the pass after that */
static bool rec_delete(store_t *st, uint16_t vid, const char *key, size_t klen, uint32_t zid) {
  if (xs_unbulk(st) < 0) return false;
  const bool was = zs_del(zid);                           /* (before the delete: the id may be another copy's right after it) */
  const int r = XFR_DEL_FAIL() ? -EIO : store_delete_name(st, vid, key, klen);
  if (r == 0 || r == -ENOENT) return true;
  if (was) zs_add(zid);
  atomic_store_explicit(&X.del_failed, true, memory_order_relaxed);
  const uint32_t n = atomic_load_explicit(&X.del_fails, memory_order_relaxed);
  int64_t none = 0;
  if (atomic_compare_exchange_strong_explicit(&X.del_at_ms, &none, dns_mono_ms() + (n >= 6 ? XFR_DEL_RETRY_MAX_MS : (int64_t)1000 << n), memory_order_acq_rel, memory_order_relaxed)) {
    atomic_store_explicit(&X.del_fails, n + 1, memory_order_relaxed);
    pthread_mutex_lock(&X.mu);
    pthread_cond_broadcast(&X.cv);
    pthread_mutex_unlock(&X.mu);
  }
  return false;
}

/* ---- 0.8: zones that were taken out for good: a member that leaves its catalog, a secondary whose row of the database was deleted.  When such a zone is back it is a new one (RFC 9432 §5.3: the member was deleted
 * with its state), and must not answer with the data of before: its copy goes when it is taken out, not with a later pass, and before the change is published, so that no restart finds it either.  (A zone { } that
 * leaves the configuration keeps its copy until the pass, as a zone file stays on the disk.)
 * The keys are remembered meanwhile: a copy that could not be deleted, or that a transfer wrote while the zone was being taken out, is not used (restore_do()) and not kept up to date (after_refresh_pinned()).
 * `cut`: the last entry made before the zones left: what an entry made later writes is the copy of the zone that is back.  A row of the database: `sid` is its domains.id (0: any), another row of the name is another
 * zone, whenever its entry was made; `key` is its key, for the pass, which forgets the ones that have no copy (gone_sweep()). */
typedef struct gone {
  struct gone *next;
  const char *const *zone;                                 /* the caller's, valid until leave_end() */
  char view[KARIDNS_VIEW_NAME_MAX];
  int kind;
  uint64_t cut;
  int64_t sid;
  char key[XFR_KEY_MAX + 1];
  size_t n, live, nzone;
  bool busy;                                               /* between leave_begin() and leave_end() */
  struct { uint64_t h; bool dead; } k[];                   /* by h */
} gone_t;
static struct { pthread_mutex_t mu; gone_t *first; _Atomic size_t n; } GN = { .mu = PTHREAD_MUTEX_INITIALIZER };
#ifdef KARIDNS_UNIT_TEST
size_t xfr_store_test_gone(void) { return atomic_load_explicit(&GN.n, memory_order_acquire); }
pthread_mutex_t *xfr_store_test_copy_lock(const char *key, size_t klen) { return copy_lock_of(key, klen); }
#endif
static int cmp_gone(const void *a, const void *b) {
  const uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
  return x < y ? -1 : x > y;
}
static size_t gone_at(const gone_t *g, uint64_t h) {      /* (g->n: not there) */
  size_t lo = 0, hi = g->n;
  while (lo < hi) {
    const size_t mid = lo + (hi - lo) / 2;
    if (g->k[mid].h < h) lo = mid + 1;
    else hi = mid;
  }
  return lo < g->n && g->k[lo].h == h && !g->k[lo].dead ? lo : g->n;
}
static bool gone_other(const gone_t *g, int64_t sid) { return g->sid != 0 && sid != 0 && g->sid != sid; }
static bool gone_has(uint64_t h, int64_t sid) {
  if (atomic_load_explicit(&GN.n, memory_order_acquire) == 0) return false;
  bool r = false;
  pthread_mutex_lock(&GN.mu);
  for (const gone_t *g = GN.first; g && !r; g = g->next) r = !gone_other(g, sid) && gone_at(g, h) < g->n;
  pthread_mutex_unlock(&GN.mu);
  return r;
}
static void gone_unlink_locked(gone_t *g) {
  for (gone_t **p = &GN.first; *p; p = &(*p)->next)
    if (*p == g) {
      *p = g->next;
      atomic_fetch_sub_explicit(&GN.n, 1, memory_order_release);
      free(g);
      return;
    }
}
/* the copy of before is deleted, or the entry `id` of the row `sid` has written another one (UINT64_MAX: deleted).  The lock of the key is held.  end: the list of a leave_end() */
static void gone_clear(uint64_t h, uint64_t id, int64_t sid, const gone_t *end) {
  if (atomic_load_explicit(&GN.n, memory_order_acquire) == 0) return;
  pthread_mutex_lock(&GN.mu);
  for (gone_t *g = GN.first, *nx; g; g = nx) {
    nx = g->next;
    if (g->busy && id == UINT64_MAX && g != end) continue;      /* (the change is not published: the entry that leaves can write its copy again until then, and leave_end() looks once more) */
    const size_t i = g->cut < id || gone_other(g, sid) ? gone_at(g, h) : g->n;
    if (i == g->n) continue;
    g->k[i].dead = true;
    if (--g->live == 0 && !g->busy) gone_unlink_locked(g);
  }
  pthread_mutex_unlock(&GN.mu);
}
/* the copy with this key, when it has one: deleted.  The lock of the key is held.  false: it is still there */
static bool left_copy_delete(store_t *st, uint16_t vid, const char *key, size_t klen) {
  store_read_lock();
  const uint32_t zid = store_find(st, vid, key, klen);
  store_read_unlock();
  if (zid == STORE_NONE) return true;
  if (!rec_delete(st, vid, key, klen, zid)) return false;
  atomic_fetch_add_explicit(&X.gc_deleted, 1, memory_order_relaxed);
  return true;
}
static bool late_add(store_t *st, const store_zone_t *z, bool del);
/* (leave_begin(), db_leave())  Nothing can be written yet: the first pass after the checkpoint of the start deletes it.  The GC would not when a catalog of the view is broken: it keeps the copies of all members */
static bool leaving_copy_delete(store_t *st, uint16_t vid, const char *key, size_t klen) {
  const bool off = writes_off(st);                         /* (looked at first: it can end meanwhile) */
  if (left_copy_delete(st, vid, key, klen)) return true;
  store_zone_t z;
  store_read_lock();
  const uint32_t zid = off ? store_find(st, vid, key, klen) : STORE_NONE;
  const bool have = zid != STORE_NONE && store_zone_get(st, zid, &z) == 0;
  store_read_unlock();
  if (have) (void)late_add(st, &z, true);
  return false;
}
/* The zones `zone` of the view leave: their copies are deleted (the journal has it when this returns), and what comes back from now on takes none.  Called before the change is published, with no lock held.  The
 * handle for leave_end(), NULL: nothing to do there */
static void *leave_begin(const char *view, const char *const *zone, size_t n) {
  store_t *st = atomic_load_explicit(&X.st, memory_order_acquire);
  const int vid = xfr_store_vid();
  if (!st || vid < 0 || n == 0 || !zs_any() || view_nokey(view)) return NULL;      /* (a view whose tag is another view's stores nothing: the key is a zone of the other one) */
  gone_t *g = calloc(1, sizeof(*g) + n * sizeof(g->k[0]));
  char k[XFR_KEY_MAX + 1];
  if (g) {
    g->zone = zone;
    g->nzone = n;
    g->kind = XFR_K_MEMBER;
    g->busy = true;
    g->cut = zone_entry_last_id();
    snprintf(g->view, sizeof(g->view), "%s", view);
    for (size_t i = 0; i < n; i++) {
      const int kl = xfr_key_make(view, g->kind, zone[i], k, sizeof(k));
      if (kl > 0) g->k[g->n++].h = key_hash(k, (size_t)kl);
    }
    qsort(g->k, g->n, sizeof(g->k[0]), cmp_gone);
    size_t w = 0;
    for (size_t i = 0; i < g->n; i++)
      if (w == 0 || g->k[w - 1].h != g->k[i].h) g->k[w++] = g->k[i];
    g->n = g->live = w;
    pthread_mutex_lock(&GN.mu);
    g->next = GN.first;
    GN.first = g;
    atomic_fetch_add_explicit(&GN.n, 1, memory_order_release);
    pthread_mutex_unlock(&GN.mu);
  } else {
    syslog(LOG_ERR, "[Store] out of memory for the list of the catalog members that leave; their stored copies are deleted all the same");
  }
  const bool defer = store_defer(st, true) == 0;           /* (one wait for the journal, not one for each) */
  for (size_t i = 0; i < n; i++) {
    const int kl = xfr_key_make(view, XFR_K_MEMBER, zone[i], k, sizeof(k));
    if (kl <= 0) continue;
    pthread_mutex_t *const cl = copy_lock(k, (size_t)kl);
    (void)leaving_copy_delete(st, (uint16_t)vid, k, (size_t)kl);
    pthread_mutex_unlock(cl);
  }
  if (defer) {
    (void)store_settle(st);
    (void)store_defer(st, false);
  }
  return g;
}
/* after the publish, or when nothing was changed after all (the zones are still there, and store their copies again with their next refresh): what the entries that left wrote meanwhile goes too */
static void leave_end(void *h, bool published) {
  gone_t *const g = h;
  if (!g) return;
  store_t *st = atomic_load_explicit(&X.st, memory_order_acquire);
  const int vid = xfr_store_vid();
  char k[XFR_KEY_MAX + 1];
  for (size_t i = 0; published && st && vid >= 0 && i < g->nzone; i++) {
    const int kl = xfr_key_make(g->view, g->kind, g->zone[i], k, sizeof(k));
    if (kl <= 0) continue;
    const uint64_t kh = key_hash(k, (size_t)kl);
    pthread_mutex_t *const cl = copy_lock(k, (size_t)kl);
    if (gone_has(kh, 0) && left_copy_delete(st, (uint16_t)vid, k, (size_t)kl)) gone_clear(kh, UINT64_MAX, 0, g);
    pthread_mutex_unlock(cl);
  }
  pthread_mutex_lock(&GN.mu);
  g->busy = false;
  g->zone = NULL;
  if (!published || g->live == 0) gone_unlink_locked(g);
  pthread_mutex_unlock(&GN.mu);
}
static void db_gone(void);
static bool db_identity(const xfr_state_t *s, const char *view, const char *zone, int64_t sid) {      /* is the copy one of this row? */
  return s->identity == xfr_identity(XFR_K_DB_SLAVE, zone, view, NULL, sid) || s->identity == xfr_identity(XFR_K_DB_CONSUMER, zone, view, NULL, sid);
}
/* The row of a zone of the database was deleted (sid: its domains.id; 0: the loader found no zone of this name): the copy of the secondary goes, before the record of the zone does (one journal: a restart finds
 * both, or the record alone).  The ingest thread, which does not wait for a copy that is being written (it may be a large one): that one is remembered, and the pass deletes it */
static void db_leave(const char *view, const char *zone, int64_t sid) {
  store_t *st = atomic_load_explicit(&X.st, memory_order_acquire);
  const int vid = xfr_store_vid();
  char k[XFR_KEY_MAX + 1];
  if (!st || vid < 0 || !zs_any() || view_nokey(view)) return;
  const int kl = xfr_key_make(view, XFR_K_DB_SLAVE, zone, k, sizeof(k));
  if (kl <= 0) return;
  store_zone_t z;
  xfr_state_t s;
  store_read_lock();
  const uint32_t zid = store_find(st, (uint16_t)vid, k, (size_t)kl);
  const int r = zid == STORE_NONE ? -ENOENT : store_zone_get(st, zid, &z);
  store_read_unlock();
  pthread_mutex_t *const cl = copy_lock_of(k, (size_t)kl);
  const bool mine = pthread_mutex_trylock(cl) == 0;
  if (r == -ENOENT && mine) {
    pthread_mutex_unlock(cl);
    return;
  }
  /* (the copy of another row of this name stays: its secondary is here already) */
  const bool other = r == 0 && sid != 0 && xfr_state_decode(z.digest, sizeof(z.digest), &s) == 0 && !db_identity(&s, view, zone, sid);
  /* (the lock is held elsewhere and there is no copy: it may be this zone's first one that is written.  The pass forgets the mark if it is not) */
  const bool ok = other || (mine && leaving_copy_delete(st, (uint16_t)vid, k, (size_t)kl));
  if (mine) pthread_mutex_unlock(cl);
  if (ok) return;
  gone_t *g = calloc(1, sizeof(*g) + sizeof(g->k[0]));
  if (g) {
    g->n = g->live = 1;
    g->cut = zone_entry_last_id();
    g->sid = sid;
    memcpy(g->key, k, (size_t)kl + 1);
    snprintf(g->view, sizeof(g->view), "%s", view);
    g->k[0].h = key_hash(k, (size_t)kl);
    pthread_mutex_lock(&GN.mu);
    g->next = GN.first;
    GN.first = g;
    atomic_fetch_add_explicit(&GN.n, 1, memory_order_release);
    pthread_mutex_unlock(&GN.mu);
  }
  db_gone();
}
/* a pass: the rows that left and have no copy (another zone's lock was held when they did), or whose name has the copy of another row by now, are forgotten */
static void gone_sweep(store_t *st, uint16_t vid) {
  if (atomic_load_explicit(&GN.n, memory_order_acquire) == 0) return;
  size_t n = 0, cap = 0;
  struct { char key[XFR_KEY_MAX + 1], view[KARIDNS_VIEW_NAME_MAX]; int64_t sid; } *v = NULL;
  pthread_mutex_lock(&GN.mu);
  for (const gone_t *g = GN.first; g; g = g->next) cap += g->key[0] != 0;
  v = cap ? malloc(cap * sizeof(*v)) : NULL;                /* (no memory: the next pass) */
  for (const gone_t *g = GN.first; v && g; g = g->next) {
    if (!g->key[0]) continue;
    memcpy(v[n].key, g->key, sizeof(v[n].key));
    memcpy(v[n].view, g->view, sizeof(v[n].view));
    v[n++].sid = g->sid;
  }
  pthread_mutex_unlock(&GN.mu);
  for (size_t i = 0; i < n; i++) {
    const size_t kl = strlen(v[i].key);
    const uint64_t h = key_hash(v[i].key, kl);
    uint32_t tag = 0;
    char kc = 0, zone[STORE_NAME_MAX + 2];
    store_zone_t z;
    xfr_state_t s;
    pthread_mutex_t *const cl = copy_lock(v[i].key, kl);
    store_read_lock();
    const uint32_t zid = store_find(st, vid, v[i].key, kl);
    const int r = zid == STORE_NONE ? -ENOENT : store_zone_get(st, zid, &z);
    store_read_unlock();
    const bool other = r == 0 && v[i].sid != 0 && xfr_key_parse(v[i].key, kl, &tag, &kc, zone, sizeof(zone)) == 0 && xfr_state_decode(z.digest, sizeof(z.digest), &s) == 0 && !db_identity(&s, v[i].view, zone, v[i].sid);
    if (r == -ENOENT || other) gone_clear(h, UINT64_MAX, 0, NULL);
    pthread_mutex_unlock(cl);
  }
  free(v);
}

static uint16_t img_flags(const zone_image_t *img) {
  uint16_t f = STORE_F_XFR;
  if (img->flags & ZONE_IMAGE_F_ALIAS) f |= STORE_F_ALIAS;
  if (img->flags & ZONE_IMAGE_F_WILDCARD) f |= STORE_F_WILDCARD;
  if (img->n_nsec > 0 || img->n_n3chains > 0) f |= STORE_F_PRESIGNED;
  return f;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* the writes at the end of a refresh (3.1)                                                                        */
/* ------------------------------------------------------------------------------------------------------------- */

typedef struct {
  zone_version_t *v;
  uint32_t serial;
  time_t last_ok, expire_at;
  uint8_t origin;
  bool rx;
  bool any;                                           /* (round 3, P1-B) xfr_take_any_serial: the data of the primary the zone was, not a transfer */
  zone_ext_shared_t *rxsh;                            /* P4 (R1): the settings the primary sent (a reference; NULL: none) */
} pin_t;

/* R2 (D5): settings the primary sent are in force for the zone (rxcfg; with primary-settings no they are kept aside and not used: nothing is lost by not persisting them) */
static bool rx_in_force(const zone_db_entry_t *e) {
  const zone_x_t *x = zone_x(e);
  /* (xfr_axfr_once: the settings of this copy are still lost, as the restore found it, until the whole transfer it asks for has come: a state write meanwhile keeps the bit.  Not when the
   * AXFR is asked for because the zone was a primary (xfr_take_any_serial, P1-B): no settings were received, XFR_SF_ANY_SERIAL asks for the AXFR after a restart) */
  return x && (zone_rx_on(e) ||
               (atomic_load_explicit(&x->xfr_axfr_once, memory_order_relaxed) && !atomic_load_explicit(&x->xfr_take_any_serial, memory_order_relaxed)));
}

/* the values of a state write, under the writer lock (rx_sh belongs to the writers) */
static void collect_locked(zone_db_entry_t *e, pin_t *p) {
  p->serial = atomic_load_explicit(&e->serial, memory_order_relaxed);
  p->last_ok = atomic_load_explicit(&e->last_successful_transfer, memory_order_relaxed);
  p->expire_at = atomic_load_explicit(&e->expire_at, memory_order_relaxed);
  p->origin = e->xfr_origin;
  p->rx = rx_in_force(e);
  const zone_x_t *x = zone_x(e);
  p->any = x && atomic_load_explicit(&x->xfr_take_any_serial, memory_order_relaxed);
  p->rxsh = x && x->rx_sh ? zone_ext_shared_ref(x->rx_sh) : NULL;
}

/* P4 (R1, D5): the id in settings.dat of the settings the primary sent (written once per text; outside every lock and read section: it may append to the file); 0: none, or not kept */
static uint32_t rx_id_of(const pin_t *p) { return p->rxsh ? db_store_rx_settings_id(p->rxsh) : 0; }

/* Values under the writer lock into locals; the version pinned with xfr_refs inside a read section (as dir_put_locked() does); both are left before the store is called (2.5) */
static bool pin_active(zone_db_entry_t *e, pin_t *p) {
  memset(p, 0, sizeof(*p));
  pthread_mutex_lock(&e->writer_lock);
  rcu_aux_read_lock();
  zone_version_t *v = atomic_load_explicit(&e->rcu.active, memory_order_acquire);
  collect_locked(e, p);
  if (v && v->image && v->image->n_rrs > 0) {
    zone_image_soa_t nums;
    const uint32_t soa = zone_image_apex_soa(v->image);
    if (soa != ZONE_IMAGE_NONE && zone_image_soa(v->image, soa, NULL, 0, NULL, 0, &nums) == 0 && nums.serial == p->serial) {
      atomic_fetch_add_explicit(&v->xfr_refs, 1, memory_order_acq_rel);
      p->v = v;
    }
  }
  rcu_aux_read_unlock();
  pthread_mutex_unlock(&e->writer_lock);
  return p->v != NULL;
}
static void pin_release(pin_t *p) {
  if (p->v) atomic_fetch_sub_explicit(&p->v->xfr_refs, 1, memory_order_acq_rel);
  p->v = NULL;
  zone_ext_shared_unref(p->rxsh);
  p->rxsh = NULL;
}

/* rx_id: the id of the primary's settings in settings.dat (R1); settings in force that have none are lost at a restart (R2: the state says so, the restore asks for the whole zone) */
static void state_of(const xinfo_t *xi, const pin_t *p, uint32_t rx_id, time_t attempt_at, xfr_state_t *s) {
  memset(s, 0, sizeof(*s));
  s->kind = (uint8_t)xi->kind;
  s->identity = xi->identity;
  s->primaries = xi->primaries;
  xfr_state_set_times(s, p->last_ok, p->expire_at);
  if (p->origin == XFR_ORIGIN_FILE || p->origin == XFR_ORIGIN_STORE_FILE) s->flags |= XFR_SF_FROM_FILE;
  s->rx_settings = rx_id;
  if (p->rx && !rx_id) s->flags |= XFR_SF_RX_LOST;
  if (p->any) s->flags |= XFR_SF_ANY_SERIAL;
  s->last_attempt = attempt_at <= 0 ? 0 : attempt_at > (time_t)UINT32_MAX ? UINT32_MAX : (uint32_t)attempt_at;
}

/* the view serves a zone of e's name now (a zone that is not of the database) */
static bool name_served(const zone_db_entry_t *e) {
  rcu_aux_read_lock();
  zone_db_snapshot_t *snap = acquire_zone_snapshot();
  view_snapshot_t *vs = snap ? snapshot_find_view(snap, zone_vname(e)) : NULL;
  const bool served = vs && find_zone_exact_in_view(vs, e->domain) != NULL;
  rcu_aux_read_unlock();
  return served;
}

/* may e write the zone's copy now (asked with the lock of the key held, copy_lock(), for the write itself)?  Not when e is gone or another entry has taken its place (its transfer ended after that): the record may be the copy of the new entry.  One case for a database secondary: the copy is what a restart has: the primary that took the place is not stored yet
 * (db_copy_wanted()).  Else the copy of a zone that is a primary again, or a secondary again with another copy, would be the older data */
static bool copy_writer(zone_db_entry_t *e) {
  if (entry_current(e)) return true;
  if (e->source != ZONE_SRC_DB) return false;
  bool cat = false, image = false;
  int64_t sid = 0;
  return !dbreg_db_secondary_of(zone_vname(e), e->domain, &cat, &sid) && db_store_copy_need(zone_vname(e), e->domain, &sid, &image) == 1 && !image;
}

static void ask_pass(void);

/* the whole image of the active version, with the state (NO_DEGRADE: no room keeps the old copy, M1) */
static int put_image(store_t *st, uint16_t vid, zone_db_entry_t *e, const xinfo_t *xi, time_t attempt_at) {
  pin_t p;
  {
    const int ur = xs_unbulk(st);
    if (ur < 0) return ur;
  }
  if (!pin_active(e, &p)) {
    pin_release(&p);
    return -ENOENT;
  }
  if (p.last_ok <= 0) p.last_ok = attempt_at;           /* (a version from a file without mtime: the refresh just confirmed it) */
  xfr_state_t s;
  state_of(xi, &p, rx_id_of(&p), attempt_at, &s);
  if (xi->still) s.flags |= XFR_SF_STILL;
  store_meta_t m;
  memset(&m, 0, sizeof(m));
  m.flags = img_flags(p.v->image);
  m.serial = p.serial;
  m.settings = xi->settings;                            /* (P3, 2.1: a database secondary names its settings, so that the restore needs no loader; else 0) */
  m.stamp_time = (uint64_t)time(NULL);                  /* the save time of these bytes (D7) */
  xfr_state_encode(&s, m.digest);
#ifdef KARIDNS_TEST_EVICT
  if (X.kill_zone[0] && (strcmp(X.kill_zone, "1") == 0 || strcasecmp(X.kill_zone, e->domain) == 0)) {
    syslog(LOG_WARNING, "[Store] KARIDNS_TEST_XFR_KILL_BEFORE_PUT: the process is killed between the install of '%s' (serial %u) and its put", e->domain, p.serial);
    kill(getpid(), SIGKILL);
  }
#endif
  int r;
  bool replaced = false;
  if ((uint64_t)p.v->image->total_size > 0x7fffffffu) r = -EFBIG;
  else {
    uint32_t zid = STORE_NONE;
#ifdef KARIDNS_UNIT_TEST
    if (atomic_load_explicit(&xfr_store_test_put_fail, memory_order_relaxed) > 0 && atomic_fetch_sub_explicit(&xfr_store_test_put_fail, 1, memory_order_relaxed) > 0) r = -ENOSPC;
    else
#endif
    {
      pthread_mutex_t *const cl = copy_lock(xi->key, (size_t)xi->klen);
      replaced = !copy_writer(e);
      atomic_fetch_add(&X.putting, 1);
      r = replaced ? -ESTALE : store_put_ex(st, vid, xi->key, (size_t)xi->klen, &m, p.v->image, p.v->image->total_size, STORE_PUT_NO_DEGRADE, &zid);
      if (r == 0 && xi->kind != XFR_K_REPLICA) zs_add(zid);      /* (the GC does not look at those) */
      if (r == 0) gone_clear(key_hash(xi->key, (size_t)xi->klen), e->id, xi->sid, NULL);
      atomic_fetch_sub(&X.putting, 1);
      pthread_mutex_unlock(cl);
    }
  }
  pin_release(&p);
  if (replaced) return r;
  if (r == 0) {
    zone_x_t *const x = zone_x(e);
    if (x) atomic_store_explicit(&x->xfr_copy_unread, false, memory_order_relaxed);
    atomic_fetch_add_explicit(&X.puts, 1, memory_order_relaxed);
  } else if (r == -ENOSPC || r == -EDQUOT) {
    atomic_fetch_add_explicit(&X.put_nospc, 1, memory_order_relaxed);
    if (dns_said_once_per(&X.nospc_logged_ms, dns_mono_ms(), 60000)) {
      syslog(LOG_WARNING, "[Store] (store.full) no room for the copy of secondary zone '%s' (view '%s'): the copy stored before (if any) and its state are kept, the next refresh stores it again "
                          "(xfr.put_nospc; after a restart in this state the zone may expire earlier than it would have)", e->domain, zone_vname(e));
    }
  } else if (r == -EFBIG) {
    atomic_fetch_add_explicit(&X.unstorable, 1, memory_order_relaxed);
    syslog(LOG_WARNING, "[Store] the copy of secondary zone '%s' is over 2 GiB and is not stored (xfr.unstorable)", e->domain);
  } else {
    atomic_fetch_add_explicit(&X.put_errors, 1, memory_order_relaxed);
    syslog(LOG_ERR, "[Store] (store.write) the copy of secondary zone '%s' (view '%s') could not be stored: %s (xfr.put_errors)", e->domain, zone_vname(e), strerror(-r));
  }
  return r;
}

static int put_state(store_t *st, uint16_t vid, zone_db_entry_t *e, const xinfo_t *xi, uint32_t expect_serial, const xfr_state_t *s) {
  uint8_t dg[STORE_DIGEST_LEN];
  xfr_state_encode(s, dg);
  {
    const int ur = xs_unbulk(st);
    if (ur < 0) return ur;
  }
  pthread_mutex_t *const cl = copy_lock(xi->key, (size_t)xi->klen);
  const bool replaced = !copy_writer(e);
  const int r = replaced ? -ESTALE : store_set_digest(st, vid, xi->key, (size_t)xi->klen, expect_serial, xi->settings, dg, STORE_F_XFR, 0);
  pthread_mutex_unlock(cl);
  if (replaced) return r;
  if (r == 0) atomic_fetch_add_explicit(&X.state_writes, 1, memory_order_relaxed);
  else if (r == -ESTALE || r == -ENOENT) atomic_fetch_add_explicit(&X.state_stale, 1, memory_order_relaxed);       /* (replaced or gone meanwhile: the next outcome writes again) */
  else atomic_fetch_add_explicit(&X.put_errors, 1, memory_order_relaxed);
  return r;
}

/* Is the stored `d` copy with this state one of a zone of the database?  It is when the registry has a database secondary of its identity (the same kind and domains.id), or when the record of the zone has no
 * image to answer from and names the copy's domains.id: the loader has not sent the secondary yet (its restore waits for the loader, 4.4), or a primary took its place whose version is not stored, or could not be:
 * the copy is what a restart has, also when the primary is in memory.  Only a record that still has the image of the primary in memory needs no copy (one of an earlier life would hide that image after a
 * restart).  Another zone of the name (another kind or row), or neither: no.  A record that cannot be read: yes, nothing is deleted for it. */
static bool db_copy_wanted(const char *view, const char *zone, const xfr_state_t *s) {
  bool cat = false, image = false;
  int64_t sid = 0;
  if (dbreg_db_secondary_of(view, zone, &cat, &sid)) return xfr_identity(cat ? XFR_K_DB_CONSUMER : XFR_K_DB_SLAVE, zone, view, NULL, sid) == s->identity;
  const int need = db_store_copy_need(view, zone, &sid, &image);
  if (need < 0) return true;
  if (need == 0 || (image && dbreg_lookup_entry(view, zone))) return false;
  return xfr_identity(s->kind, zone, view, NULL, sid) == s->identity;
}

static void after_refresh_pinned(store_t *st, uint16_t vid16, zone_db_entry_t *e, int outcome, time_t attempt_at);
static void after_refresh(zone_db_entry_t *e, int outcome, time_t attempt_at) {
  store_t *st = atomic_load_explicit(&X.st, memory_order_acquire);
  const int vid = xfr_store_vid();
  if (!st || vid < 0 || !e) return;
  rcu_aux_thread_pin();                              /* (pin_active() enters a read section with the writer lock held: the slot is taken first, as xfr_attempt() does for the install) */
  after_refresh_pinned(st, (uint16_t)vid, e, outcome, attempt_at);
  rcu_aux_thread_unpin();
  /* 0.8: the first refresh of a catalog since the start: the copies of the members that it did not name are kept until then (gc_run()), and the pass that its new members asked for came before xfr_refreshed was set:
   * another one, or the copy of a member that left while the server was stopped stays until the next change, and is served when the member is back */
  zone_x_t *const x = zone_x(e);
  if (x && atomic_load_explicit(&x->xfr_refreshed, memory_order_acquire) && !atomic_exchange_explicit(&x->xfr_first_pass, true, memory_order_acq_rel)) {
    rcu_aux_read_lock();
    server_config_t *cfg = acquire_config_snapshot();
    const zone_config_t *zc = e->is_catalog_member ? NULL : zone_entry_config(cfg, e);
    const bool cat = zc && zc->is_catalog;
    release_config_snapshot(cfg);
    rcu_aux_read_unlock();
    if (cat) ask_pass();
  }
}

/* the write of this outcome is made by a pass of the restore thread.  One that waits already goes only when this one writes as much: a version that was transferred is stored also when the refresh after it failed, or
 * found it up to date, before the pass came (a failure writes its time into the state of the copy, no image) */
static void retry_note(zone_x_t *x, int outcome) {
  int was = atomic_load_explicit(&x->xfr_store_retry, memory_order_relaxed);
  while ((was == 0 || outcome < was) && !atomic_compare_exchange_weak_explicit(&x->xfr_store_retry, &was, outcome, memory_order_acq_rel, memory_order_relaxed)) {}
}
_Static_assert(XFR_OUT_TRANSFERRED < XFR_OUT_UPTODATE && XFR_OUT_UPTODATE < XFR_OUT_FAILED, "retry_note(): the one that writes more is the smaller number");
static void put_off(store_t *st, zone_db_entry_t *e, int outcome, time_t attempt_at) {
  zone_x_t *const x = zone_x_need(e);                                    /* (a secondary has its extension from the start; no memory: the write waits for the next refresh) */
  if (x) {
    atomic_store_explicit(&x->xfr_store_retry_at, attempt_at, memory_order_relaxed);
    retry_note(x, outcome);
  }
  (void)xs_unbulk(st);
  retry_ask();                                        /* (also when the checkpoint ended just now) */
}

static void after_refresh_pinned(store_t *st, uint16_t vid16, zone_db_entry_t *e, int outcome, time_t attempt_at) {
  const int vid = vid16;
  xinfo_t xi;
  if (!entry_info_now(e, &xi)) return;
  if (outcome != XFR_OUT_NONE && store_start_pending(st)) {              /* (0.8: before the settings are looked at, whose text may be written) */
    put_off(st, e, outcome, attempt_at);
    return;
  }
  if (xi.db) xi.settings = db_store_settings_id_of(e);  /* (P3: may append the text to settings.dat once; outside any read section, no lock held) */
  /* a zone of the database that was a primary (dns_db_store.c, "the order of the writes"): while the record keeps the image of the primary, no copy that a restart could not use (no id of its settings).  A record
   * that is the primary's needs no look here: an entry that a primary replaced writes nothing (copy_writer(), asked by each write below), and one that is still in the registry is about to be replaced (the record
   * is written first): a restart answers from the primary whatever the copy has, and the pass that the replacement asks for deletes the copy */
  const int hs = xi.db ? db_store_handover_state(zone_vname(e), e->domain) : HOS_NONE;
  if (hs == HOS_KEPT && xi.settings == 0) return;
  if (outcome != XFR_OUT_NONE && store_bulk_pending(st)) {              /* (0.7: put off until the end of the unlogged fill is on disk, xs_unbulk(); the restore thread's pass writes it) */
    put_off(st, e, outcome, attempt_at);
    return;
  }
  zone_x_t *const wx = outcome != XFR_OUT_NONE ? zone_x(e) : NULL;      /* (one that waits for a pass is made here with this one, not once more by the pass: the image was written twice) */
  const int waits = wx && atomic_load_explicit(&wx->xfr_store_retry, memory_order_relaxed) != 0 ? atomic_exchange_explicit(&wx->xfr_store_retry, 0, memory_order_acq_rel) : 0;
  if (waits != 0 && waits < outcome) outcome = waits;
  store_zone_t z;
  const bool have = rec_get(st, (uint16_t)vid, &xi, &z) == 0 && !gone_has(key_hash(xi.key, (size_t)xi.klen), xi.sid);      /* (the copy of a zone that was taken out is none of this one's) */
  bool wrote = false;
  zone_x_t *const ux = zone_x(e);
  const bool unread = ux && atomic_load_explicit(&ux->xfr_copy_unread, memory_order_relaxed);      /* (the image of the record could not be used by the restore: as if there were none) */
  if (hs == HOS_KEPT && outcome == XFR_OUT_FAILED &&
      (!have || unread || z.state != STORE_STATE_STORED || z.serial != atomic_load_explicit(&e->serial, memory_order_acquire))) {
    wrote = put_image(st, (uint16_t)vid, e, &xi, attempt_at) == 0;      /* (the write of the primary's data failed, what is there is of an earlier life: made again with the masters down too) */
  } else if (outcome == XFR_OUT_TRANSFERRED) {
    wrote = put_image(st, (uint16_t)vid, e, &xi, attempt_at) == 0;
  } else if (outcome == XFR_OUT_UPTODATE) {
    const uint32_t serial = atomic_load_explicit(&e->serial, memory_order_acquire);
    /* (a record of this key that is of another zone or kind, or whose state cannot be read, is not written over with this zone's state: it is put whole, 2.3 identity) */
    xfr_state_t old;
    const bool mine = have && xfr_state_decode(z.digest, sizeof(z.digest), &old) == 0 && old.kind == xi.kind && old.identity == xi.identity;
    if (mine && !unread && copy_writer(e) && xfr_uptodate_action(have, z.state, z.flags, z.serial, serial) == XFR_UP_STATE) {
      pin_t p;
      memset(&p, 0, sizeof(p));
      pthread_mutex_lock(&e->writer_lock);
      collect_locked(e, &p);
      pthread_mutex_unlock(&e->writer_lock);
      xfr_state_t s;
      state_of(&xi, &p, rx_id_of(&p), attempt_at, &s);
      pin_release(&p);
      wrote = put_state(st, (uint16_t)vid, e, &xi, p.serial, &s) == 0;
    } else {
      /* M2: no record, a KNOWN one (a scrub, the cleaner, a bad image at the restore), another serial (a put that found no room), a zone from `file` never transferred, a GC race:
       * the whole active image */
      wrote = put_image(st, (uint16_t)vid, e, &xi, attempt_at) == 0;
      if (wrote) atomic_fetch_add_explicit(&X.puts_uptodate, 1, memory_order_relaxed);
    }
  } else if (outcome == XFR_OUT_FAILED && have && (z.flags & STORE_F_XFR) && copy_writer(e)) {
    /* the attempt time and the failure bit; the stored last-ok and deadline stay as they were (2.3: a failure never moves the expire clock on disk) */
    xfr_state_t old, upd;
    if (xfr_state_decode(z.digest, sizeof(z.digest), &old) == 0 && old.kind == xi.kind && old.identity == xi.identity) {
      upd = old;
      upd.flags |= XFR_SF_FAILED;
      upd.last_attempt = attempt_at > 0 ? (uint32_t)attempt_at : 0;
      /* (P3: a database secondary whose settings changed writes the new id even when nothing else did) */
      if (z.settings == xi.settings && xfr_failure_skip(&old, &upd, time(NULL), atomic_load_explicit(&e->retry, memory_order_relaxed)))
        atomic_fetch_add_explicit(&X.state_skipped, 1, memory_order_relaxed);
      else
        wrote = put_state(st, (uint16_t)vid, e, &xi, z.serial, &upd) == 0;
    }
  }
  if (wrote) {
    (void)store_journal_wait(st, 4);                 /* (the journal bound, as the ingest thread: no lock is held here) */
    if (!entry_current(e)) {                         /* M6: the entry left while this was written (a reconfiguration, a catalog change): no orphan */
      store_zone_t nz;
      pthread_mutex_t *const cl = copy_lock(xi.key, (size_t)xi.klen);
      const bool other = !xi.db && name_served(e);    /* (the zone has another entry, which may have written the copy since: the GC judges it) */
      if (!other && rec_get(st, (uint16_t)vid, &xi, &nz) == 0) {
        xfr_state_t ns;
        /* (another entry of the same key may own the record now: only a record of this entry's identity goes.  The copy of a zone of the database is no orphan while a restart would answer from it: the primary
         * that replaced this secondary is not in the store) */
        if (xfr_state_decode(nz.digest, sizeof(nz.digest), &ns) == 0 && ns.identity == xi.identity && !(xi.db && db_copy_wanted(zone_vname(e), e->domain, &ns))) {
          if (rec_delete(st, (uint16_t)vid, xi.key, (size_t)xi.klen, nz.zid)) atomic_fetch_add_explicit(&X.orphans_deleted, 1, memory_order_relaxed);
        }
      }
      pthread_mutex_unlock(cl);
      if (other) ask_pass();
    } else if (hs == HOS_KEPT) {                     /* the copy is there: the image of the primary goes (a failure: the next write of the copy, or a restart, does it) */
#ifdef KARIDNS_UNIT_TEST
      void (*dh)(zone_db_entry_t *) = atomic_load_explicit(&db_ingest_test_handover_done_hook, memory_order_acquire);
      if (dh) dh(e);
#endif
      (void)db_store_handover_done(zone_vname(e), e->domain);
    }
  }
}

/* ------------------------------------------------------------------------------------------------------------- */
/* the restore (4.3)                                                                                               */
/* ------------------------------------------------------------------------------------------------------------- */

enum { RS_OFF = 0, RS_NOT_PENDING, RS_NONE, RS_IDENTITY, RS_BAD, RS_FILE_WON, RS_HAS_VERSION, RS_RESTORED, RS_NOINFO, RS_MEMORY };

/* 0.8 B3: is the record a copy of this zone, of the feed that has the entry?  *s: its state */
static bool repl_mine(const store_zone_t *z, const xinfo_t *xi, xfr_state_t *s) {
  return xfr_state_decode(z->digest, sizeof(z->digest), s) == 0 && s->kind == XFR_K_REPLICA && (s->identity == xi->identity || xi->identity == 0);
}
/* the time in the record of a feed; 0: there is none */
static uint32_t repl_sub_time(store_t *st, uint16_t vid, const char *view, const char *feed) {
  xinfo_t xi = { .klen = feed ? xfr_key_make(view, XFR_K_REPL_SUB, feed, xi.key, sizeof(xi.key)) : -1 };
  store_zone_t z;
  xfr_state_t s;
  return xi.klen > 0 && rec_get(st, vid, &xi, &z) == 0 && xfr_state_decode(z.digest, sizeof(z.digest), &s) == 0 && s.kind == XFR_K_REPL_SUB ? s.last_ok : 0;
}
#define RX_NOBODY "allow-transfer { none; };\n"

/* the record is as it was read: nobody has written a copy or a state since */
static bool same_copy(const store_zone_t *a, const store_zone_t *b) {
  return a->zid == b->zid && a->state == b->state && a->serial == b->serial && a->stamp_time == b->stamp_time && a->img_len == b->img_len && memcmp(a->digest, b->digest, STORE_DIGEST_LEN) == 0;
}

static void make_known(store_t *st, uint16_t vid, const char *key, size_t klen, const store_zone_t *z) {
  store_meta_t m;
  memset(&m, 0, sizeof(m));
  m.flags = z->flags;
  m.serial = z->serial;
  m.settings = z->settings;
  m.stamp_gen = z->stamp_gen;
  m.stamp_time = z->stamp_time;
  memcpy(m.digest, z->digest, STORE_DIGEST_LEN);
  (void)store_set_known(st, vid, key, klen, &m, NULL);
}

/* 0.8: the restore reads the copies while the checkpoint of the start runs, and nothing can be written: what it decided about one that cannot be used (KNOWN; of another zone: deleted) is made by the first pass after
 * it, before the writes of the refreshes.  It was lost before, and the copy was there for the next start, or taken for a good one by a refresh that found the zone up to date.  false: no memory */
struct late { late_t *next; bool del; store_zone_t z; /* (z.name as long as it is) */ };
/* (mu held) the same waits already: a member can leave again and again, and with a full disk the checkpoint is not over for as long as that.  It is noted if not (no memory for that: it waits twice) */
static bool late_there(uint32_t zid, bool del) {
  const uint64_t i = (uint64_t)zid * 2 + del, bit = 1ull << (i % 64);
  const size_t w = (size_t)(i / 64);
  if (w >= X.late_ids.nw) {
    size_t nw = X.late_ids.nw ? X.late_ids.nw : 16;
    while (nw <= w) nw *= 2;
    uint64_t *const n = realloc(X.late_ids.w, nw * sizeof(*n));
    if (!n) return false;
    memset(n + X.late_ids.nw, 0, (nw - X.late_ids.nw) * sizeof(*n));
    X.late_ids.w = n;
    X.late_ids.nw = nw;
  }
  const bool there = X.late_ids.w[w] & bit;
  X.late_ids.w[w] |= bit;
  return there;
}
static bool late_add(store_t *st, const store_zone_t *z, bool del) {
  const size_t n = offsetof(store_zone_t, name) + strlen(z->name) + 1;
  late_t *const l = malloc(offsetof(late_t, z) + n);     /* (thousands of members can leave at once) */
  if (l) {
    memcpy(&l->z, z, n);
    l->del = del;
    pthread_mutex_lock(&X.mu);
    const bool there = late_there(z->zid, del);
    if (!there) {
      l->next = X.late;
      X.late = l;
    }
    pthread_mutex_unlock(&X.mu);
    if (there) free(l);
  }
  (void)xs_unbulk(st);
  retry_ask();                                        /* (also when the checkpoint ended just now) */
  return l != NULL;
}
static late_t *late_take(void) {
  pthread_mutex_lock(&X.mu);
  late_t *const l = X.late;
  X.late = NULL;
  free(X.late_ids.w);
  X.late_ids = (zbits_t){ 0 };
  pthread_mutex_unlock(&X.mu);
  return l;
}
/* (the restore thread)  Only while the copy is the one that was looked at.  A refresh may have written its state since (KNOWN all the same: the image is the one that is bad); a put has another place */
static void late_run(store_t *st, uint16_t vid) {
  if (writes_off(st)) return;
  for (late_t *l = late_take(), *nx; l; l = nx) {
    nx = l->next;
    const size_t kl = strlen(l->z.name);
    store_zone_t now;
    pthread_mutex_t *const cl = copy_lock(l->z.name, kl);
    store_read_lock();
    const bool have = store_zone_get(st, l->z.zid, &now) == 0 && now.view == vid && strcmp(now.name, l->z.name) == 0;
    store_read_unlock();
    if (have && l->del && same_copy(&now, &l->z)) {
      const uint64_t h = key_hash(l->z.name, kl);
      if (rec_delete(st, vid, l->z.name, kl, now.zid) && gone_has(h, 0)) {      /* (leaving_copy_delete()) */
        atomic_fetch_add_explicit(&X.gc_deleted, 1, memory_order_relaxed);
        gone_clear(h, UINT64_MAX, 0, NULL);
      }
    } else if (have && !l->del && now.state == STORE_STATE_STORED && now.loc == l->z.loc) make_known(st, vid, l->z.name, kl, &now);
    pthread_mutex_unlock(cl);
    free(l);
    progress_stamp();
  }
}

static void log_expired(zone_db_entry_t *e, time_t deadline, time_t last_ok, bool serving, bool restart) {
  char a[40], b[40];
  fmt_utc(deadline, a, sizeof(a));
  fmt_utc(last_ok, b, sizeof(b));
  kdns_logc(LOGC_GENERAL, LOG_WARNING, "[Zone] (zone.expired) secondary-expired: expired zone '%s' view '%s' expired %sat %s, last successful refresh %s; %s", e->domain, zone_vname(e),
            restart ? "while stopped " : "", a, b, serving ? "serving stale data (serve-stale, RFC 8767, EDE 3)" : "answering SERVFAIL (EDE 24)");
}

/* #203 review (design 2.5): a state write of the restore (the KNOWN marking of a copy that cannot be used) is made only by the holder of the entry's is_transferring, so that it cannot
 * interleave with the write at the end of a refresh (one that runs after the safety net gave up on the entry).  When a refresh holds it, the restore leaves the record alone: that
 * refresh writes the record, and the scrub of the store finds a damaged image that is still there.  Deletes need no CAS (a delete wins, 2.5). */
static void make_known_cas(zone_db_entry_t *e, store_t *st, uint16_t vid, const xinfo_t *xi, const store_zone_t *z) {
  bool idle = false;
  if (writes_off(st)) {
    (void)late_add(st, z, false);
    zone_x_t *const x = zone_x_need(e);
    if (x) atomic_store_explicit(&x->xfr_copy_unread, true, memory_order_relaxed);      /* (until then, too: a refresh that finds the zone up to date puts the image, and a copy of a feed is not read again and again) */
    return;
  }
  if (!atomic_compare_exchange_strong_explicit(&e->is_transferring, &idle, true, memory_order_acq_rel, memory_order_relaxed)) return;
  store_zone_t now;
  pthread_mutex_t *const cl = copy_lock(xi->key, (size_t)xi->klen);
  if (rec_get(st, vid, xi, &now) == 0 && same_copy(&now, z)) make_known(st, vid, xi->key, (size_t)xi->klen, z);       /* (another entry of the zone may have written a good one since) */
  pthread_mutex_unlock(cl);
  atomic_store_explicit(&e->is_transferring, false, memory_order_release);
}

static int restore_do(zone_db_entry_t *e, bool own) {
  store_t *st = atomic_load_explicit(&X.st, memory_order_acquire);
  const int vidi = xfr_store_vid();
  if (!st || vidi < 0) return RS_OFF;
  const uint16_t vid = (uint16_t)vidi;
  xinfo_t xi;
  if (!entry_info_now(e, &xi)) return RS_NOINFO;
  /* step 1: the record; every decision from store_zone_get()'s values (M3) */
  store_zone_t z;
  if (rec_get(st, vid, &xi, &z) != 0 || z.state != STORE_STATE_STORED || !(z.flags & STORE_F_XFR)) {
    atomic_fetch_add_explicit(&X.s_none, 1, memory_order_relaxed);
    return RS_NONE;
  }
  const uint64_t kh = key_hash(xi.key, (size_t)xi.klen);
  if (gone_has(kh, xi.sid)) {                                      /* (the zone was taken out for good and is back, and its copy of before is still there) */
    pthread_mutex_t *const gl = copy_lock(xi.key, (size_t)xi.klen);
    if (gone_has(kh, xi.sid) && left_copy_delete(st, vid, xi.key, (size_t)xi.klen)) gone_clear(kh, UINT64_MAX, 0, NULL);
    pthread_mutex_unlock(gl);
    atomic_fetch_add_explicit(&X.s_none, 1, memory_order_relaxed);
    return RS_NONE;
  }
  /* step 2: the identity (another zone of this key: a tag collision, a view renamed, a member with a new unique-id, RFC 9432 §5.4 / §5.6) */
  xfr_state_t s;
  const bool feed = xi.kind == XFR_K_REPLICA;
  if (feed && !repl_mine(&z, &xi, &s)) return RS_IDENTITY;      /* (0.8 B3: nothing is deleted here: whether the copy goes is not decided by who finds it) */
  if (!feed && (xfr_state_decode(z.digest, sizeof(z.digest), &s) != 0 || s.kind != xi.kind || s.identity != xi.identity)) {
    store_zone_t now;
    pthread_mutex_t *const cl = copy_lock(xi.key, (size_t)xi.klen);
    if (writes_off(st)) (void)late_add(st, &z, true);
    else if (rec_get(st, vid, &xi, &now) == 0 && same_copy(&now, &z)) (void)rec_delete(st, vid, xi.key, (size_t)xi.klen, z.zid);
    pthread_mutex_unlock(cl);
    atomic_fetch_add_explicit(&X.restore_identity, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&X.s_none, 1, memory_order_relaxed);
    syslog(LOG_INFO, "[Store] the stored copy of secondary zone '%s' (view '%s') is of another zone (the view, the kind or the catalog member's unique-id changed): it is deleted, the zone starts without it",
           e->domain, zone_vname(e));
    return RS_IDENTITY;
  }
  /* step 3: the image, read and checked as an attach checks it; a heap copy (W8: MAP would pin its segment for ever, COPY's buffer is the store's).  #203 review (R2'): this is one
   * step of the restore thread however big the image is: the safety net gives it the time to read and check it at 10 MB/s on top of its 30 s */
  if (own) {
    atomic_store_explicit(&X.item_allow_ms, (int64_t)(z.img_len / 10000u), memory_order_relaxed);
    progress_stamp();
  }
  store_img_t img;
  store_read_lock();
  int r = store_image_read(st, z.zid, &img);
  store_read_unlock();
#ifdef KARIDNS_UNIT_TEST
  const char *oom = atomic_load_explicit(&xfr_store_test_read_enomem, memory_order_acquire);
  if (r == 0 && oom && strcasecmp(oom, e->domain) == 0) {
    store_img_release(st, &img);
    r = -ENOMEM;
  }
#endif
  bool ok = r == 0;
  /* 0.8: a copy whose checksum is right was written so: another version of KariDNS made it, or a rule or a limit is another one now.  It is not served, and it stays on the disk until the zone is stored again: with the
   * version of before, or with the limit raised, it is what the zone starts from.  (Not when it is the image of something else.) */
  bool keep = r == 0;
  /* 0.7: a failure that says nothing about the copy (no memory to read or check it, a read error other than a wrong checksum) does not mark
   * the copy KNOWN: it stays STORED, the zone starts without it this time (RS_MEMORY, as when no memory is left to install it below), and a
   * later restore can still use it.  Only a copy that is wrong (checksum, structure, policy, serial, a limit) is given up. */
  bool transient = r != 0 && r != -EBADMSG;
  zone_image_soa_t nums;
  memset(&nums, 0, sizeof(nums));
  char why[700] = "";                                     /* (two names fit) */
  if (ok) {
    const zone_image_t *zi = img.data;
    ok = img.len >= sizeof(zone_image_t) && ((uintptr_t)img.data & 7u) == 0 && zi->magic == ZONE_IMAGE_MAGIC && zi->version == ZONE_IMAGE_VERSION && zi->total_size == img.len;
    if (!ok) snprintf(why, sizeof(why), "not an image that this version of KariDNS reads");
    if (ok) {
      const int vr = zone_image_validate(img.data, img.len, why, sizeof(why));
      ok = vr == 0;
      transient = vr == -2;                                  /* (out of memory) */
    }
    if (ok) {
      const uint32_t apex = zone_image_find_name(zi, e->domain), soa = zone_image_apex_soa(zi);
      ok = apex != ZONE_IMAGE_NONE && apex == zi->apex_name && soa != ZONE_IMAGE_NONE && zone_image_soa(zi, soa, NULL, 0, NULL, 0, &nums) == 0 && nums.serial == z.serial;
      if (!ok) snprintf(why, sizeof(why), "not the image of the zone, or another serial");
      keep = ok;
    }
    /* review 2026-11-23 D-L5 / D-L6: as the attach of a stored database zone does (dns_db_store.c attach_build()), the copy is looked at as an image that
     * arrives now: the rules of the zone and of every source (zone_image_check_policy(); an image an older build wrote, or one stored before a rule was
     * made), then the limits of the configuration as they are now (max-records & co., zone_limits_gate_image(): a limit tightened since the transfer).  A
     * copy that fails is not used: the next refresh transfers the zone, which the transfer then checks the same way */
    if (ok) {
      const zone_image_policy_t pol = { e->domain, z.serial, UINT64_MAX, 0, 0, 0, true, (zi->flags & ZONE_IMAGE_F_TINYDNS) != 0, true };
      const int pr = zone_image_check_policy(img.data, img.len, &pol, why, sizeof(why));
      ok = pr == 0;
      transient = pr == -2;                                  /* (out of memory) */
    }
    if (ok) {
      const int lr = zone_limits_gate_image(e, zi, "the restore of the stored copy");      /* (logged by it) */
      if (lr != 0) {
        ok = false;
        transient = lr == -2;                                /* (out of memory) */
        snprintf(why, sizeof(why), "%s", transient ? "out of memory checking the limits" : "over a limit of the configuration");
      }
    }
  } else {
    snprintf(why, sizeof(why), "%s", r == -EBADMSG ? "the checksum is wrong" : strerror(-r));
  }
  void *copy = NULL;
  if (ok) {
    copy = malloc(img.len);
    if (copy) memcpy(copy, img.data, img.len);
  }
  const size_t ilen = r == 0 ? img.len : 0;
  if (r == 0) store_img_release(st, &img);
  if (!ok && transient) {
    syslog(LOG_WARNING, "[Store] the secondary's stored copy of '%s' (view '%s') could not be read or checked now (%s); the zone starts without it, the copy is kept",
           e->domain, zone_vname(e), why[0] ? why : "out of memory");
    return RS_MEMORY;
  }
  if (!ok) {
    zone_x_t *const kx = keep ? zone_x_need(e) : NULL;
    if (kx) atomic_store_explicit(&kx->xfr_copy_unread, true, memory_order_relaxed);      /* (no memory for the mark: an up-to-date refresh would take the copy for good, so it is given up as a damaged one) */
    else make_known_cas(e, st, vid, &xi, &z);        /* (the next refresh stores the zone again: the up-to-date rule puts the image) */
    atomic_fetch_add_explicit(&X.restore_bad, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&X.s_none, 1, memory_order_relaxed);
    syslog(LOG_WARNING, "[Store] (store.damaged) the secondary's stored copy of '%s' (view '%s') cannot be used (%s); it is stored again by the next refresh%s", e->domain, zone_vname(e), why,
           kx ? ", and kept until then" : "");
    return RS_BAD;
  }
  if (!copy) return RS_MEMORY;
  zone_version_t *ver = zone_version_new_ext((zone_image_t *)copy, dns_alloc_size(copy, ilen), NULL, NULL);
  if (!ver) {
    free(copy);
    return RS_MEMORY;
  }
  /* P4 (R1, D5): the settings the primary sent with this copy, read back from settings.dat (hostile: checked and parsed again; file I/O, so before the writer lock).  A copy whose
   * settings were not kept (R2: XFR_SF_RX_LOST), or whose id names no usable text, asks for the whole zone at its first refresh */
  zone_ext_shared_t *rxsh = s.rx_settings ? db_store_rx_settings_get(s.rx_settings) : NULL;
  const bool rx_lost = (s.flags & XFR_SF_RX_LOST) || (s.rx_settings && !rxsh);
  if (feed) {
    if (!rxsh) rxsh = zone_rx_settings_parse_ex(RX_NOBODY, sizeof(RX_NOBODY) - 1, NULL, 0);      /* (it is served, and nobody may transfer it until it has been fetched again, unless its `replicate` says who) */
    if (!rxsh) {
      zone_version_free(ver);
      return RS_MEMORY;
    }
    rxsh->ext.rx_allow_transfer = true;               /* (a canonical text has every condition of the primary) */
    if (!(s.flags & XFR_SF_STILL)) {
      const uint32_t t = repl_sub_time(st, vid, zone_vname(e), atomic_load_explicit(&zone_xr(e)->replica_feed, memory_order_acquire));
      if (t > s.last_ok) s.last_ok = t;
    }
  }
  /* steps 4 and 5: under the writer lock, the install rule (4.1): no version, or the version of the `file` that the copy beats (D7); never over a transferred version */
  const time_t now = time(NULL);
  pthread_mutex_lock(&e->writer_lock);
  zone_version_t *cur = atomic_load_explicit(&e->rcu.active, memory_order_acquire);
  if (cur && (!cur->image || cur->image->n_rrs == 0)) cur = NULL;     /* (the empty version of a secondary that has nothing yet) */
  if (cur) {
    const bool file_ver = e->xfr_origin == XFR_ORIGIN_FILE;
    const bool file_wins = file_ver && xfr_file_wins(zone_xr(e)->last_loaded_mtime, atomic_load_explicit(&e->serial, memory_order_relaxed), z.stamp_time, z.serial);
    if (!file_ver || file_wins) {
      pthread_mutex_unlock(&e->writer_lock);
      zone_ext_shared_unref(rxsh);
      zone_version_free(ver);
      if (file_wins) {
        atomic_fetch_add_explicit(&X.file_won, 1, memory_order_relaxed);
        atomic_fetch_add_explicit(&X.s_file, 1, memory_order_relaxed);
        syslog(LOG_INFO, "[Store] secondary zone '%s' (view '%s'): its file is newer than the stored copy and has a greater serial (%u > %u): the file is served, the copy is replaced by the next refresh",
               e->domain, zone_vname(e), atomic_load_explicit(&e->serial, memory_order_relaxed), z.serial);
        return RS_FILE_WON;
      }
      return RS_HAS_VERSION;
    }
  }
  uint32_t rf = nums.refresh, rt = nums.retry, ex = nums.expire;
  xfr_clamp_timers(&xi.eff, nums.refresh, nums.retry, nums.expire, &rf, &rt, &ex);
  xfr_times_t tm;
  xfr_state_times(&s, ex, now, &tm);
  atomic_store_explicit(&e->serial, z.serial, memory_order_relaxed);
  atomic_store_explicit(&e->refresh, rf, memory_order_relaxed);
  atomic_store_explicit(&e->retry, rt, memory_order_relaxed);
  atomic_store_explicit(&e->expire, ex, memory_order_relaxed);
  atomic_store_explicit(&e->last_successful_transfer, tm.last_ok, memory_order_release);
  atomic_store_explicit(&e->expire_at, tm.expire_at, memory_order_release);
  e->xfr_origin = (s.flags & XFR_SF_FROM_FILE) ? XFR_ORIGIN_STORE_FILE : XFR_ORIGIN_STORE;
  /* design 4.3 step 5: no difference is computed against the version it replaces (NULL, not `cur`): that version is the `file`'s, and a file -> store difference is no history of
   * the zone (RFC 1995 §4: the IXFR sequences are changes the primary made), it costs compute_ixfr_diff() under the writer lock, and when the stored serial is the lower one (the
   * D7 case: a retransfer to a lower serial) it would put a reversed difference into the history.  The first IXFR a downstream secondary asks of this serial gets the whole zone.
   * (No NOTIFY: the downstream secondaries have this serial, or ask for it at their refresh.)
   * The settings of the primary are in force before the data is installed, as a transfer puts them (handle_axfr_event(): the glue and the response cache of the version read them). */
  if (rxsh) atomic_store_explicit(&e->data_follows, true, memory_order_seq_cst);      /* (until the data is there: who may transfer the zone by these settings does not get that of the `file`) */
  zone_ext_shared_t *rxold = rxsh ? zone_rx_settings_apply_locked(e, rxsh) : NULL;
  if (feed && !rx_slot_get(&zone_xr(e)->rxcfg)) {      /* (no memory: never without its settings, who may transfer it is in them) */
    zone_ext_shared_unref(zone_rx_settings_apply_locked(e, rxold));
    atomic_store_explicit(&e->data_follows, false, memory_order_release);
    pthread_mutex_unlock(&e->writer_lock);
    zone_version_free(ver);
    return RS_MEMORY;
  }
  zone_install_version(e, ver, NULL, false);
  atomic_store_explicit(&e->data_follows, false, memory_order_release);
  const time_t deadline = zone_expire_deadline(e);
  atomic_store_explicit(&e->next_check, xfr_restore_next_check(&s, rt, deadline, now), memory_order_release);
  pthread_mutex_unlock(&e->writer_lock);
  zone_ext_shared_unref(rxold);                       /* (no settings before a restore installs: NULL; or the object itself when there was no memory to keep it) */
  if (rxsh) atomic_fetch_add_explicit(&X.rx_restored, 1, memory_order_relaxed);
  if (tm.clamped)
    syslog(LOG_WARNING, "[Store] secondary zone '%s' (view '%s'): the times of the stored copy are ahead of the clock (the clock went back?): taken as now in memory, not written back",
           e->domain, zone_vname(e));
  /* step 6: other primaries than when the copy was written: the data is kept, refreshed at once */
  if (s.primaries != xi.primaries) {
    atomic_store_explicit(&e->refresh_now, true, memory_order_release);
    syslog(LOG_INFO, "[Store] secondary zone '%s' (view '%s'): the primaries changed since the copy was stored; the copy is served and the zone is refreshed now", e->domain, zone_vname(e));
  }
  zone_x_t *x = zone_x_need(e);
  if (rx_lost && x) atomic_store_explicit(&x->xfr_axfr_once, true, memory_order_relaxed);
  if ((s.flags & XFR_SF_ANY_SERIAL) && x) {          /* (round 3, P1-B: the copy is the data of the primary the zone was; no transfer came yet: the first one is an AXFR taken whatever its serial) */
    atomic_store_explicit(&x->xfr_take_any_serial, true, memory_order_relaxed);
    atomic_store_explicit(&x->xfr_axfr_once, true, memory_order_relaxed);
  }
  if (rx_lost) atomic_fetch_add_explicit(&X.rx_lost, 1, memory_order_relaxed);
  atomic_fetch_add_explicit(&X.restored, 1, memory_order_relaxed);
  atomic_fetch_add_explicit(&X.s_restored, 1, memory_order_relaxed);
  if (deadline > 0 && now > deadline) {
    atomic_fetch_add_explicit(&X.restored_expired, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&X.s_expired, 1, memory_order_relaxed);
    /* no line from this thread (D9: the per-zone event lines are at most XFR_EVENTS_PER_MIN a minute, the rest go into the summary; event_ok() belongs to the control thread's tick):
     * the tick sees the expired zone when this thread clears the pending bit and says `expired while stopped` through its own limit */
    if (x) x->exp_stopped = true;
  }
  /* 7: a catalog zone's members come from its restored version (on this thread, not in a hook); they are made restore-pending and restored by the next pass */
  if (xi.kind == XFR_K_CATALOG) {
    rcu_aux_read_lock();
    server_config_t *cfg = acquire_config_snapshot();
    const zone_config_t *zcfg = zone_entry_config((server_config_t *)cfg, e);
    if (zcfg && zcfg->is_catalog) catalog_process_membership(e, zcfg, zone_vname(e));
    release_config_snapshot(cfg);
    rcu_aux_read_unlock();
  }
  return RS_RESTORED;
}

static int restore_one(zone_db_entry_t *e) {
  if (!atomic_load_explicit(&e->restore_pending, memory_order_acquire)) return RS_NOT_PENDING;
#ifdef KARIDNS_UNIT_TEST
  void (*h)(zone_db_entry_t *) = atomic_load_explicit(&xfr_store_test_restore_hook, memory_order_acquire);
  if (h) h(e);
#endif
  if (!atomic_load_explicit(&e->restore_pending, memory_order_acquire)) return RS_NOT_PENDING;   /* (the tick's safety net gave up on it meanwhile: the zone refreshes without its copy) */
  const int r = restore_do(e, true);
  (void)zone_restore_pending_clear(e);              /* R2: every way out clears it */
  atomic_store_explicit(&X.item_allow_ms, 0, memory_order_relaxed);
  progress_stamp();
  return r;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* the pass: the pending entries, then the diff GC (5)                                                             */
/* ------------------------------------------------------------------------------------------------------------- */

/* a small open-addressing set of 64-bit hashes (the keys of the current secondaries) */
typedef struct { uint64_t *h; size_t cap, n; } hset_t;
static bool hset_add(hset_t *s, uint64_t h) {
  if ((s->n + 1) * 2 > s->cap) {
    size_t nc = s->cap ? s->cap * 2 : 256;
    uint64_t *nh = calloc(nc, sizeof(*nh));
    if (!nh) return false;
    for (size_t i = 0; i < s->cap; i++) {
      if (!s->h[i]) continue;
      size_t j = s->h[i] & (nc - 1);
      while (nh[j]) j = (j + 1) & (nc - 1);
      nh[j] = s->h[i];
    }
    free(s->h);
    s->h = nh;
    s->cap = nc;
  }
  size_t j = h & (s->cap - 1);
  while (s->h[j]) {
    if (s->h[j] == h) return true;
    j = (j + 1) & (s->cap - 1);
  }
  s->h[j] = h;
  s->n++;
  return true;
}
static bool hset_has(const hset_t *s, uint64_t h) {
  if (!s->cap) return false;
  size_t j = h & (s->cap - 1);
  while (s->h[j]) {
    if (s->h[j] == h) return true;
    j = (j + 1) & (s->cap - 1);
  }
  return false;
}

/* ---- P3: the database secondaries (3.3, 4.4, 5) ---- */

/* the database views of the configuration, by store tag (a view whose tag is an earlier view's is left out: its zones are not persisted, 2.2).  none: the view says "database none;": the copies of its
 * zones are kept for the time when the line is gone, as the store keeps its primaries, and are not restored.  scan: db_start_scan() restores them now */
typedef struct { uint32_t tag; bool none, scan; char name[KARIDNS_VIEW_NAME_MAX]; } dbv_t;
typedef struct { int n; dbv_t v[]; } dbvs_t;
/* (free() it; NULL: no memory) */
static dbvs_t *dbvs_of(const server_config_t *cfg) {
  const view_config_t *const first = cfg && cfg->database.enabled ? cfg->views : NULL;
  size_t nv = 0;
  for (const view_config_t *v = first; v; v = v->next) nv++;
  dbvs_t *const o = calloc(1, sizeof(*o) + nv * sizeof(o->v[0]));
  for (const view_config_t *v = o ? first : NULL; v; v = v->next) {
    if (!v->name || view_nokey(v->name)) continue;
    o->v[o->n].tag = xfr_view_tag(v->name);
    o->v[o->n].none = v->database_none;
    snprintf(o->v[o->n].name, sizeof(o->v[o->n].name), "%s", v->name);
    o->n++;
  }
  return o;
}
static const dbv_t *dbvs_find(const dbvs_t *o, uint32_t tag) {
  for (int i = 0; i < o->n; i++)
    if (o->v[i].tag == tag) return &o->v[i];
  return NULL;
}

static bool held_has(uint32_t tag) {
  for (size_t i = 0; i < X.n_held; i++)
    if (X.held[i] == tag) return true;
  return false;
}

static int copy_state_in(store_t *st, int vid, const char *view, const char *zone) {
  char k[XFR_KEY_MAX + 1];
  const int kl = xfr_key_make(view, XFR_K_DB_SLAVE, zone, k, sizeof(k));
  if (!st || vid < 0 || kl < 0) return XFR_COPY_NONE;
  store_zone_t z;
  store_read_lock();
  const uint32_t zid = store_find(st, (uint16_t)vid, k, (size_t)kl);
  const int r = zid == STORE_NONE ? -ENOENT : store_zone_get(st, zid, &z);
  store_read_unlock();
  if (zid == STORE_NONE) return XFR_COPY_NONE;
  xfr_state_t s;
  return r == 0 && xfr_state_decode(z.digest, sizeof(z.digest), &s) == 0 && (s.flags & XFR_SF_ANY_SERIAL) ? XFR_COPY_PRIMARY : XFR_COPY_TRANSFER;
}
int xfr_store_db_copy_state(const char *view, const char *zone) { return copy_state_in(atomic_load_explicit(&X.st, memory_order_acquire), xfr_store_vid(), view, zone); }

/* a stored primary is about to become a secondary: a copy of an earlier life as a secondary goes first.  It is older than the record's image, and the first thing a restart would look at once the record is marked
 * (db_store_handover_open()).  false: it is still there.  The ingest thread does not wait for the write of another zone's copy, which may be a large one: "not now", as for a delete that failed */
bool xfr_store_db_copy_clear(const char *view, const char *zone) {
  if (xfr_store_db_copy_state(view, zone) == XFR_COPY_NONE) return true;
  store_t *st = atomic_load_explicit(&X.st, memory_order_acquire);
  const int vid = xfr_store_vid();
  char k[XFR_KEY_MAX + 1];
  const int kl = xfr_key_make(view, XFR_K_DB_SLAVE, zone, k, sizeof(k));
  if (!st || vid < 0 || kl < 0) return true;
  bool ok = true;
  pthread_mutex_t *const cl = copy_lock_of(k, (size_t)kl);
  if (pthread_mutex_trylock(cl) != 0) return false;
  if (db_store_handover_state(view, zone) == HOS_PRIMARY) {
    store_read_lock();
    const uint32_t zid = store_find(st, (uint16_t)vid, k, (size_t)kl);
    store_read_unlock();
    ok = zid == STORE_NONE || rec_delete(st, (uint16_t)vid, k, (size_t)kl, zid);
  }
  pthread_mutex_unlock(cl);
  return ok;
}

/* a record of a database view that keeps the image of the primary it was (the process ended in the middle of the change): the ingest thread restores the secondary's copy, or makes the zone a primary again.  Not
 * in a view that takes no zones of the database now */
static void ho_post(store_t *st, const store_zone_t *z) {
  const char *view = store_view_name(st, z->view);
  char zone[STORE_NAME_MAX + 2];
  if (!view) return;
  bool on = false;
  rcu_aux_read_lock();                                /* (few records are such: the configuration is walked for each) */
  server_config_t *cfg = acquire_config_snapshot();
  for (const view_config_t *v = cfg && cfg->database.enabled ? cfg->views : NULL; v && !on; v = v->next) on = v->name && !v->database_none && strcasecmp(v->name, view) == 0;
  release_config_snapshot(cfg);
  rcu_aux_read_unlock();
  if (!on) return;
  snprintf(zone, sizeof(zone), "%s.", z->name);
  atomic_fetch_add_explicit(&X.dbj_posted, 1, memory_order_acq_rel);
  if (!db_ingest_xfr_restore_post(view, zone)) {
    atomic_fetch_sub_explicit(&X.dbj_posted, 1, memory_order_acq_rel);
    atomic_store_explicit(&X.dbj_hold, true, memory_order_release);     /* (no memory: the zone waits for the loader) */
  }
}

/* 0.8 B3: is it the key of a zone of another server's feed, or of the feed? */
static bool repl_key(const char *key) {
  char kc, zone[STORE_NAME_MAX + 2];
  return xfr_repl_key_parse(key, strlen(key), NULL, &kc, zone, sizeof(zone)) == 0;
}

/* the only full scan (W7): the records of the reserved view, by zone id, in chunks (the read section is left between them) */
static void zs_build(store_t *st, uint16_t vid) {
  uint32_t cur = 0;
  for (;;) {
    store_zone_t z;
    int n = 0, r = 1;
    store_read_lock();
    while (n < 4096 && (r = store_iter(st, &cur, &z)) != 0) {
      if (r == 1 && z.view == vid && repl_key(z.name)) atomic_store_explicit(&X.repl_any, true, memory_order_relaxed);
      else if (r == 1 && z.view == vid) zs_add(z.zid);
      else if (r == 1 && z.state == STORE_STATE_STORED && (z.flags & STORE_F_NONSTORE)) ho_post(st, &z);
      n++;
    }
    store_read_unlock();
    progress_stamp();
    if (r == 0) break;
  }
  atomic_store_explicit(&X.zs_built, true, memory_order_release);
}

/* ... and when no copies are kept in this run (no reserved view, no restore thread; xfr_store_core_start()): the zones of those records are primaries again, before anything asks for them: their image is what
 * there is.  Not one whose copy has the data of a transfer, which is newer: it waits for the loader */
void xfr_store_undo_kept(store_t *st) {
  const int cv = store_view_id(st, KARIDNS_XFR_STORE_VIEW);
  uint32_t cur = 0;
  uint64_t n = 0;
  for (int r = 1; r != 0;) {
    store_zone_t z;
    char view[STORE_VIEW_NAME_MAX + 1] = "", zone[STORE_NAME_MAX + 2];
    store_read_lock();
    for (int k = 0; k < 4096 && !view[0] && (r = store_iter(st, &cur, &z)) != 0; k++) {
      if (r != 1 || (int)z.view == cv || z.state != STORE_STATE_STORED || !(z.flags & STORE_F_NONSTORE)) continue;
      const char *vn = store_view_name(st, z.view);
      if (vn) snprintf(view, sizeof(view), "%s", vn);
      snprintf(zone, sizeof(zone), "%s.", z.name);
    }
    store_read_unlock();
    if (view[0] && copy_state_in(st, cv, view, zone) != XFR_COPY_TRANSFER && db_store_handover_undo(view, zone, -1)) n++;
  }
  if (n) syslog(LOG_NOTICE, "[Store] %" PRIu64 " zone(s) whose change from a primary to a secondary was not over when the server stopped answer as the primaries they were, until the loader sends their settings", n);
}

/* R3: the copies of the database secondaries are exempt from the GC until every restore job of the start (4.4) has run on the ingest thread */
static bool db_gc_open(void) {
  return !atomic_load_explicit(&X.dbj_hold, memory_order_acquire) &&
         atomic_load_explicit(&X.dbj_done, memory_order_acquire) >= atomic_load_explicit(&X.dbj_posted, memory_order_acquire);
}

/* the same for a key of the store: a view that is gone, or is without a database block, has no zone; the copies of one that says "database none;" are kept */
static bool db_copy_current(const dbvs_t *dv, uint32_t tag, const char *zone, const xfr_state_t *s) {
  const dbv_t *const view = dbvs_find(dv, tag);
  return view && (view->none || db_copy_wanted(view->name, zone, s));
}

#ifdef KARIDNS_UNIT_TEST
#define GC_TEST_HOOK(key) do { void (*h_)(const char *) = atomic_load_explicit(&xfr_store_test_gc_hook, memory_order_acquire); if (h_) h_(key); } while (0)
#else
#define GC_TEST_HOOK(key) ((void)0)
#endif

/* The delete of a copy that is not of a database zone: not when a rebuild came since the pass looked at the zones (gen0), the zone may be back.  The look and the delete are one step for the entry that such a
 * rebuild made: it writes its copy with the lock of the key held, so either its write comes after the delete, or the rebuild is seen here.  false: the pass has to stop (*deleted: one more) */
static bool gc_delete(store_t *st, uint16_t vid, const char *key, size_t klen, uint32_t zid, uint64_t gen0, uint64_t *deleted) {
  GC_TEST_HOOK(key);
  pthread_mutex_t *const cl = copy_lock(key, klen);
  const bool same = atomic_load_explicit(&g_zone_db_rebuild_gen, memory_order_acquire) == gen0;
  if (same && rec_delete(st, vid, key, klen, zid)) {
    (*deleted)++;
    gone_clear(key_hash(key, klen), UINT64_MAX, 0, NULL);
  }
  pthread_mutex_unlock(cl);
  progress_stamp();
  return same;
}

/* gen0: the rebuilds counted when the pass began; *changed: another one came, and the rest is left to the next pass.
 * consok: the keys of the database catalog consumers that are registered and whose members are known (cat_unknown()); exempt gets the view tag (+ 1) of every other consumer whose copy is found */
static uint64_t gc_run(store_t *st, uint16_t vid, const hset_t *cur, hset_t *exempt, const hset_t *consok, bool cur_ok, const dbvs_t *dv, uint64_t gen0, bool *changed) {
  if (!cur_ok || !atomic_load_explicit(&X.zs_built, memory_order_acquire)) return 0;      /* (a set that could not be made completely deletes nothing) */
  zbits_t b;
  if (!zs_copy(&b)) return 0;
  uint64_t deleted = 0;
  /* (P3: the members' copies are judged after the walk: a database catalog consumer whose own copy is seen in it and whose members are not known (not restored yet: its restore job, or the
   * loader, makes it later) keeps its view's members, M6 per view.  Before P3 a member of a database consumer lost its copy at the first pass of a start, when no consumer existed yet) */
  typedef struct { uint32_t zid, tag; } gcm_t;
  gcm_t *mem = NULL;
  size_t nm = 0, mcap = 0;
  for (size_t w = 0; w < b.nw; w++) {
    for (uint64_t bits = b.w[w]; bits; bits &= bits - 1) {
      const uint32_t zid = (uint32_t)(w * 64 + (size_t)__builtin_ctzll(bits));
      store_zone_t z;
      store_read_lock();
      const int gr = store_zone_get(st, zid, &z);
      store_read_unlock();
      if (gr != 0 || z.view != vid || z.state == STORE_STATE_FREE) {
        if (gr != -EBADMSG) zs_del(zid);              /* (the id is another view's now, or free) */
        continue;
      }
      const size_t kl = strlen(z.name);
      if (hset_has(cur, key_hash(z.name, kl))) continue;
      uint32_t tag = 0;
      char kc = 0, zone[STORE_NAME_MAX + 2];
      if (xfr_key_parse(z.name, kl, &tag, &kc, zone, sizeof(zone)) != 0) continue;      /* (not a key of this module: left alone) */
      xfr_state_t s;
      const bool sok = xfr_state_decode(z.digest, sizeof(z.digest), &s) == 0;
      /* P3 (5, R3): a `d` copy goes when no database secondary of its identity is registered, once every restore job of the start has run (a copy whose restore has not run yet is kept) */
      if (sok && s.kind == XFR_K_DB_CONSUMER && kc == 'd' && !hset_has(consok, key_hash(z.name, kl)) && !hset_add(exempt, (uint64_t)tag + 1)) {
        goto out;                                     /* (no memory for the exemption: nothing more is deleted this pass) */
      }
      if (sok && (s.kind == XFR_K_DB_SLAVE || s.kind == XFR_K_DB_CONSUMER)) {
        if (kc != 'd' || !db_gc_open()) continue;
        GC_TEST_HOOK(z.name);
        pthread_mutex_t *const cl = copy_lock(z.name, kl);      /* (a primary that becomes a secondary between the look and the delete writes its copy after the delete, not before it) */
        store_read_lock();                            /* (as it is now: it may have been written since it was read above) */
        const int ar = store_zone_get(st, zid, &z);
        store_read_unlock();
        const bool drop = ar == 0 && z.view == vid && z.state != STORE_STATE_FREE && strlen(z.name) == kl && xfr_state_decode(z.digest, sizeof(z.digest), &s) == 0 && !db_copy_current(dv, tag, zone, &s);
        const bool same = !drop || atomic_load_explicit(&g_zone_db_rebuild_gen, memory_order_acquire) == gen0;      /* (dv is what the pass began with: a view may be back, as in gc_delete(); a copy that is kept needs no look) */
        const bool gone = drop && same && rec_delete(st, vid, z.name, kl, zid);
        if (gone) gone_clear(key_hash(z.name, kl), UINT64_MAX, 0, NULL);
        pthread_mutex_unlock(cl);
        if (gone) deleted++;
        progress_stamp();
        if (!same) {
          *changed = true;
          goto out;
        }
        continue;
      }
      if (sok && s.kind == XFR_K_MEMBER) {
        if (nm == mcap) {
          const size_t nc = mcap ? mcap * 2 : 64;
          gcm_t *nmem = realloc(mem, nc * sizeof(*nmem));
          if (!nmem) continue;                        /* (no memory: the member is kept) */
          mem = nmem;
          mcap = nc;
        }
        mem[nm++] = (gcm_t){ zid, tag };
        continue;
      }
      if (!gc_delete(st, vid, z.name, kl, zid, gen0, &deleted)) {
        *changed = true;
        goto out;
      }
    }
  }
  for (size_t i = 0; i < nm; i++) {
    if (hset_has(exempt, (uint64_t)mem[i].tag + 1)) continue;                             /* (M6: the members of a catalog of that view are not known, cat_unknown()) */
    store_zone_t z;
    store_read_lock();
    const int gr = store_zone_get(st, mem[i].zid, &z);
    store_read_unlock();
    if (gr != 0 || z.view != vid || z.state == STORE_STATE_FREE || hset_has(cur, key_hash(z.name, strlen(z.name)))) continue;     /* (it changed meanwhile: the next pass) */
    if (!gc_delete(st, vid, z.name, strlen(z.name), mem[i].zid, gen0, &deleted)) {
      *changed = true;
      break;
    }
  }
out:
  free(b.w);
  free(mem);
  if (deleted) atomic_fetch_add_explicit(&X.gc_deleted, deleted, memory_order_relaxed);
  return deleted;
}

/* Which members a catalog zone has is not known: no usable version of it has made them since the start (a broken one came last before the stop, its file cannot be read, ...), or, of a secondary, no refresh has
 * ended yet.  The copies of the members of its view stay until it is: a restart with a broken catalog must not cost them (named keeps the files too).  A usable version is made by a rebuild, which asks for the
 * pass that deletes the copies of the members it does not list */
static bool cat_unknown(zone_db_entry_t *e) {
  const zone_x_t *const x = zone_xr(e);
  return atomic_load_explicit(&x->catalog_made, memory_order_acquire) == 0 || (e->is_secondary && !atomic_load_explicit(&x->xfr_refreshed, memory_order_acquire));
}

/* The ingest thread: the loader has sent the secondaries and catalog consumers of the database, and the published snapshot has them (true), or they are to be sent (false: a start, a view takes zones of the database
 * again).  Before that a member's copy may be one of a consumer that nobody knows of: its own copy could not be written, or cannot be read */
void xfr_store_db_known(bool known) {
  if (atomic_exchange_explicit(&X.db_known, known, memory_order_acq_rel) != known && known) ask_pass();
}

static uint64_t pass_run(bool *snap_deferred) {
  if (snap_deferred) *snap_deferred = false;
  store_t *st = atomic_load_explicit(&X.st, memory_order_acquire);
  const int vid = xfr_store_vid();
  if (!st || vid < 0) return 0;
  /* (before the snapshot is taken: a rebuild counted by the end of the pass was published after this, so the snapshot may not hold it; one counted now is in it) */
  const uint64_t rebuild_gen0 = atomic_load_explicit(&g_zone_db_rebuild_gen, memory_order_acquire);
  const bool db_known = atomic_load_explicit(&X.db_known, memory_order_acquire);      /* (before the snapshot: true, and the snapshot has the consumers) */
  zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
  if (!snap) return 0;
  zone_db_entry_t **pend = NULL, **retry = NULL;
  size_t np = 0, cap = 0, nr = 0, rcap = 0;
  hset_t cur = { 0 }, exempt = { 0 }, consok = { 0 };
  bool cur_ok = true;
  rcu_aux_read_lock();
  server_config_t *cfg = acquire_config_snapshot();
  (void)xfr_store_config_check(cfg);                  /* (2.2: first, so that the keys of this pass are the ones of the configuration in force) */
  dbvs_t *dv = dbvs_of(cfg);                           /* (P3: the database views of this configuration, for the GC of the `d` copies) */
  if (!dv) cur_ok = false;
  for (int i = 0; dv && i < dv->n; i++)
    if (held_has(dv->v[i].tag)) dv->v[i].none = true;  /* (the line is gone, and its copies have no restore jobs yet: the next pass) */
  for (int i = 0; dv && !db_known && i < dv->n; i++)
    if (!dv->v[i].none) cur_ok = hset_add(&exempt, (uint64_t)dv->v[i].tag + 1) && cur_ok;      /* (which catalogs the database has for the view is not known) */
  /* (the catalog zones of the configuration, primaries too; one that the snapshot does not have yet is as unknown) */
  for (const view_config_t *cv = cfg ? cfg->views : NULL; cv; cv = cv->next) {
    view_snapshot_t *const vs = cv->name ? snapshot_find_view(snap, cv->name) : NULL;
    for (const zone_config_t *z = cv->name ? cv->zones : NULL; z; z = z->next) {
      if (!z->is_catalog) continue;
      zone_db_entry_t *const ce = vs ? find_zone_exact_in_view(vs, z->domain) : NULL;
      if (!ce || cat_unknown(ce)) cur_ok = hset_add(&exempt, (uint64_t)xfr_view_tag(cv->name) + 1) && cur_ok;
    }
  }
  for (size_t v = 0; v < snap->view_count; v++) {
    size_t count = 0;
    zdir_elem_t *const *list = zdir_tick_list(&snap->views[v], &count);
    for (size_t i = 0; i < count; i++) {
      zone_db_entry_t *e = zdir_entry(list[i]);
      if (!e || !view_owns_elem(list[i])) continue;
      if (e->source == ZONE_SRC_REPLICA) {
        /* (0.8 B3: its copy is none of the GC's; a copy of the start is restored below) */
      } else if (e->source == ZONE_SRC_DB) {
        /* (a database catalog consumer whose members are not known keeps their copies too: M6 per view) */
        const zone_config_t *dz = zone_entry_config((server_config_t *)cfg, e);
        if (dz && dz->is_catalog && cat_unknown(e)) cur_ok = hset_add(&exempt, (uint64_t)xfr_view_tag(zone_vname(e)) + 1) && cur_ok;
        else if (dz && dz->is_catalog) {               /* (a consumer whose members are known: its copy, which the walk of the GC sees, does not hold its view's members) */
          char ck[XFR_KEY_MAX + 1];
          const int cl = xfr_key_make(zone_vname(e), XFR_K_DB_CONSUMER, e->domain, ck, sizeof(ck));
          if (cl > 0) cur_ok = hset_add(&consok, key_hash(ck, (size_t)cl)) && cur_ok;
        }
        /* (P3: its own copy is judged by the registry in the GC, db_copy_current(); a write of it that was put off is retried below) */
      } else {
        xinfo_t xi;
        /* (an entry with no key, a name too long or a view whose tag collides, is not in the set; its pending bit is cleared by the restore like any other: RS_NOINFO) */
        if (entry_info(e, cfg, snap, &xi)) cur_ok = hset_add(&cur, key_hash(xi.key, (size_t)xi.klen)) && cur_ok;
      }
      if (atomic_load_explicit(&zone_xr(e)->xfr_store_retry, memory_order_acquire) != 0) {     /* (0.7: a store write that waited for the end of an unlogged fill) */
        if (nr == rcap) {
          size_t nc = rcap ? rcap * 2 : 16;
          zone_db_entry_t **n = realloc(retry, nc * sizeof(*n));
          if (n) { retry = n; rcap = nc; }
        }
        if (nr < rcap) retry[nr++] = e;
      }
      if (atomic_load_explicit(&e->restore_pending, memory_order_acquire)) {
        if (np == cap) {
          size_t nc = cap ? cap * 2 : 64;
          zone_db_entry_t **n = realloc(pend, nc * sizeof(*n));
          if (!n) { cur_ok = false; continue; }
          pend = n;
          cap = nc;
        }
        pend[np++] = e;
      }
    }
  }
  release_config_snapshot(cfg);
  rcu_aux_read_unlock();
  /* the entries stay valid while the snapshot is retained */
  for (size_t i = 0; i < np; i++) {
    (void)restore_one(pend[i]);
    if ((i + 1) % XFR_SLICE_ZONES == 0) sched_yield();
    if (atomic_load_explicit(&X.st, memory_order_acquire) == NULL) break;
  }
  free(pend);
  late_run(st, (uint16_t)vid);
  for (size_t i = 0; i < nr; i++) {                   /* (the writes put off for the end of an unlogged fill: made now, as at the end of their refresh; one that is put off again is flagged again) */
    zone_db_entry_t *e = retry[i];
    zone_x_t *const x = zone_x(e);
    const int outcome = x ? atomic_exchange_explicit(&x->xfr_store_retry, 0, memory_order_acq_rel) : 0;
    if (outcome == 0) continue;
    /* (review L6) as the one writer of the entry, like the end of a refresh (is_transferring): a transfer that runs would install a newer version and write it while this one pins the version
     * it had before it, and this write would land after it and put the older copy (and XFR_SF_ANY_SERIAL) back.  A transfer that runs: the write is put back (retry_note()), and the next pass is a second later, not at once (the transfer takes as long as it takes) */
    bool idle = false;
    if (!atomic_compare_exchange_strong_explicit(&e->is_transferring, &idle, true, memory_order_acq_rel, memory_order_relaxed)) {
      retry_note(x, outcome);
      atomic_store_explicit(&X.retry_pace, true, memory_order_relaxed);
      retry_ask();
      continue;
    }
    after_refresh_pinned(st, (uint16_t)vid, e, outcome, atomic_load_explicit(&x->xfr_store_retry_at, memory_order_relaxed));
    atomic_store_explicit(&e->is_transferring, false, memory_order_release);
  }
  free(retry);
  /* The GC judges the copies against this pass's snapshot (cur) and the catalogs' xfr_refreshed read during the walk.  A snapshot published since (a catalog's refresh
   * installs its version, publishes the snapshot with the new members, then sets xfr_refreshed) can make the two disagree: the flag says the catalog refreshed while
   * cur does not hold its members yet, and their kept copies were deleted (CI #416, run_secondary_store_test.sh 12: "the members were not restored").  Then nothing
   * is deleted this pass and another pass is asked for, which sees the new snapshot (a publish by rebuild_zone_db_snapshot() asks for one too).
   * R3 review M-3: only a rebuild decides this, not any other snapshot: snapshot_apply_db_delta() publishes a snapshot per delta and cannot change a catalog's members
   * (rebuild_zone_db_snapshot() does), so under a stream of database changes the pointer of the active snapshot differed at the end of every pass, and the GC was put off
   * for good (a full pass a second for nothing).  The counter of the rebuilds is read before the snapshot was taken (above). */
#ifdef KARIDNS_UNIT_TEST
  void (*const pass_hook)(void) = atomic_load_explicit(&xfr_store_test_pass_hook, memory_order_acquire);
  if (pass_hook) pass_hook();
#endif
  if (cur_ok && atomic_load_explicit(&g_zone_db_rebuild_gen, memory_order_acquire) != rebuild_gen0) {
    /* (with a catalog or without: a secondary that the rebuild added or brought back is not in cur, and the store may have its copy.  restore_thread() paces the retries) */
    cur_ok = false;
    if (snap_deferred) *snap_deferred = true;
  }
  bool changed = false;                               /* (the same during the walk of the GC) */
  const uint64_t del = dv ? gc_run(st, (uint16_t)vid, &cur, &exempt, &consok, cur_ok, dv, rebuild_gen0, &changed) : 0;
  if (changed && snap_deferred) *snap_deferred = true;
  gone_sweep(st, (uint16_t)vid);
  free(consok.h);
  free(dv);
  free(cur.h);
  free(exempt.h);
  release_zone_snapshot(snap);
  return del;
}

/* How long the restore thread waits before it asks itself for another pass when a pass put its GC off because a rebuild of the snapshot happened while it ran (pass_run()):
 * XFR_GC_RETRY_FAST_MS for the first XFR_GC_RETRY_FAST tries, then XFR_GC_RETRY_SLOW_MS for as long as it goes on, never a stop (R3 xfr-features#2).
 * It stopped after 8 tries: with all 8 meeting a rebuild no pass was asked for again until a reload, a catalog refresh or a database zone that left, and the
 * copies of the zones that were gone stayed in the store (the snapshots of the database deltas, which are not rebuilds, no longer put a pass off at all).
 * 0: the pass was not deferred (the count starts again). */
#define XFR_GC_RETRY_FAST 8
#define XFR_GC_RETRY_FAST_MS 100
#define XFR_GC_RETRY_SLOW_MS 1000
unsigned xfr_gc_defer_wait_ms(bool deferred, unsigned *cnt) {
  if (!deferred) {
    *cnt = 0;
    return 0;
  }
  if (*cnt < XFR_GC_RETRY_FAST) {
    (*cnt)++;
    return XFR_GC_RETRY_FAST_MS;
  }
  return XFR_GC_RETRY_SLOW_MS;
}

static void db_start_scan(store_t *st, uint16_t vid, bool first);
static void repl_sweep(store_t *st, uint16_t vid);
static void repl_sweep_soon(store_t *st, uint16_t vid);
static void *restore_thread(void *arg) {
  dns_thread_name("kd-xfrrestore");
  long_work_thread();                    /* 0.8: a big copy is checked beside the queries (dns_long_work.h) */
  (void)arg;
  rcu_aux_thread_pin();
  store_t *st = atomic_load_explicit(&X.st, memory_order_acquire);
  const int vid = xfr_store_vid();
  if (st && vid >= 0) zs_build(st, (uint16_t)vid);
  if (st && vid >= 0) db_start_scan(st, (uint16_t)vid, true);     /* (P3, 4.4: the copies of the database secondaries, restored by jobs of the ingest thread) */
  pthread_mutex_lock(&X.mu);                          /* (0.8 B3: the zones of the feeds have their entries first, xfr_store_replicas_start()) */
  while (!X.repl_known && !X.stop) pthread_cond_wait(&X.cv, &X.mu);
  const bool sweep = !X.stop && atomic_load_explicit(&X.repl_any, memory_order_relaxed);
  pthread_mutex_unlock(&X.mu);
  if (sweep && st && vid >= 0) repl_sweep_soon(st, (uint16_t)vid);
#ifdef KARIDNS_TEST_EVICT
  /* (the thread is stalled with entries pending, and makes no progress: the tick's skip of pending entries and the 30 s safety net are tested with it) */
  for (unsigned waited = 0; X.hold_ms && waited < X.hold_ms && !X.stop; waited += 50) usleep(50000);
#endif
  unsigned snap_defer_cnt = 0;
  pthread_mutex_lock(&X.mu);
  while (!X.stop) {
    const int64_t del_at = atomic_load_explicit(&X.del_at_ms, memory_order_acquire);
    if (X.req_gen == X.done_gen && del_at != 0 && dns_mono_ms() >= del_at) {        /* (a delete failed: the GC once more) */
      atomic_store_explicit(&X.del_at_ms, 0, memory_order_release);
      X.req_gen++;
      continue;
    }
    if (X.req_gen == X.done_gen && atomic_load_explicit(&X.retry_want, memory_order_acquire)) {
      /* (0.7: writes were put off for the end of an unlogged fill: a pass once it is on disk, looked at every second) */
      if (st && !writes_off(st) && !atomic_exchange_explicit(&X.retry_pace, false, memory_order_acq_rel)) {      /* (a write that found a transfer running waits one second: the loop below) */
        atomic_store_explicit(&X.retry_want, false, memory_order_relaxed);
        if (atomic_exchange_explicit(&X.off_said, false, memory_order_acq_rel)) xfr_store_room_again();
        X.req_gen++;
        continue;
      }
      struct timespec ts;
      clock_gettime(CLOCK_REALTIME, &ts);
      ts.tv_sec += 1;
      (void)pthread_cond_timedwait(&X.cv, &X.mu, &ts);
      continue;
    }
    if (X.req_gen == X.done_gen && del_at != 0) {
      struct timespec ts;
      clock_gettime(CLOCK_REALTIME, &ts);
      ts.tv_sec += 1;                                 /* (looked at every second: the time of the retry is of the monotonic clock) */
      (void)pthread_cond_timedwait(&X.cv, &X.mu, &ts);
      continue;
    }
    if (X.req_gen == X.done_gen) {
      pthread_cond_wait(&X.cv, &X.mu);
      continue;
    }
    const uint64_t g = X.req_gen;
    pthread_mutex_unlock(&X.mu);
    progress_stamp();
    bool snap_deferred = false;
    atomic_store_explicit(&X.del_failed, false, memory_order_relaxed);
    if (st && vid >= 0 && atomic_load_explicit(&X.sweep_want, memory_order_acquire) && !writes_off(st)) {
      atomic_store_explicit(&X.sweep_want, false, memory_order_release);
      repl_sweep(st, (uint16_t)vid);
    }
    if (X.n_held && st && vid >= 0) db_start_scan(st, (uint16_t)vid, false);
    (void)pass_run(&snap_deferred);
    if (!snap_deferred && !atomic_load_explicit(&X.del_failed, memory_order_relaxed)) atomic_store_explicit(&X.del_fails, 0, memory_order_relaxed);
    pthread_mutex_lock(&X.mu);
    X.done_gen = g;
    const unsigned defer_ms = xfr_gc_defer_wait_ms(snap_deferred, &snap_defer_cnt);
    if (defer_ms) {
      if (X.req_gen == g) X.req_gen++;
      if (!X.stop) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += defer_ms / 1000;
        ts.tv_nsec += (long)(defer_ms % 1000) * 1000000L;   /* the backoff under snapshot churn (a pass asked for meanwhile wakes the wait) */
        if (ts.tv_nsec >= 1000000000L) { ts.tv_sec += 1; ts.tv_nsec -= 1000000000L; }
        (void)pthread_cond_timedwait(&X.cv, &X.mu, &ts);
      }
    }
    if (!X.first_done) {
      X.first_done = true;
      const int64_t ms = dns_mono_ms() - X.t0_ms;
      atomic_store_explicit(&X.restore_ms, (uint64_t)(ms > 0 ? ms : 0), memory_order_relaxed);
      syslog(LOG_NOTICE, "[Store] secondaries: %" PRIu64 " restored (%" PRIu64 " expired while stopped), %" PRIu64 " kept the file, %" PRIu64 " without a copy, %lld ms",
             atomic_load(&X.s_restored), atomic_load(&X.s_expired), atomic_load(&X.s_file), atomic_load(&X.s_none), (long long)ms);
    }
    pthread_cond_broadcast(&X.cv);
  }
  pthread_mutex_unlock(&X.mu);
  return NULL;
}

/* M4 d: the hook of a rebuild only asks for a pass */
static void ask_pass(void) {
  pthread_mutex_lock(&X.mu);
  /* (R2': the new pending entries are counted from now, not from the thread's last step; but only when the thread has done every pass asked so far: a thread stalled inside a pass is
   * not hidden by rebuilds that keep coming, #203 review) */
  if (X.req_gen == X.done_gen) progress_stamp();
  X.req_gen++;
  pthread_cond_broadcast(&X.cv);
  pthread_mutex_unlock(&X.mu);
}

/* P3: a database secondary left the registry (dbreg_delete(), a replacing entry): a pass, whose GC deletes its copy (5).  The hook only asks; the pass is shared by the hooks that come meanwhile */
static void db_gone(void) {
#ifdef KARIDNS_UNIT_TEST
  atomic_fetch_add_explicit(&xfr_store_test_gone_asks, 1, memory_order_relaxed);
#endif
  pthread_mutex_lock(&X.mu);
  X.req_gen++;
  pthread_cond_broadcast(&X.cv);
  pthread_mutex_unlock(&X.mu);
}

/* the image of a primary is in the store and was not before (dns_db_store.c): a copy that the zone has of an earlier life as a secondary goes */
void xfr_store_db_primary_stored(const char *view, const char *zone) {
  if (!zs_any()) return;
#ifdef KARIDNS_UNIT_TEST
  atomic_fetch_add_explicit(&xfr_store_test_stored_looks, 1, memory_order_relaxed);
#endif
  if (xfr_store_db_copy_state(view, zone) != XFR_COPY_NONE) db_gone();
}

static const xfr_store_ops_t g_ops = { .after_refresh = after_refresh, .rebuilt = ask_pass, .db_gone = db_gone, .leave_begin = leave_begin, .leave_end = leave_end, .db_leave = db_leave };

/* ------------------------------------------------------------------------------------------------------------- */
/* P3: the database secondaries (4.4: their copies are restored by jobs of the ingest thread, without the loader)  */
/* ------------------------------------------------------------------------------------------------------------- */

/* The restore thread's start: every stored `d` copy of the reserved view gets a restore job on the ingest thread (dns_db_ingest.c), which makes the zone's entry from the copy when the reconcile's
 * record of the zone (its domains.id) agrees with the copy's identity; the jobs and job_execute_secondary() run on that one thread, so a zone never gets two entries (M4 c).  A copy of a view that is
 * no database view any more (the database block or the view was removed) has no zone it could be restored into: it is deleted.  A KNOWN copy (its image was found damaged) is not restored: the
 * loader's job makes the entry and its refresh stores the copy again.
 * The copies of a view that says "database none;" are left as they are, and the view is noted (X.held).  Not first: before a pass, as long as there is such a view: the same for those whose line is gone
 * since (a reconfiguration asks for a pass).  Not for a view that gets the line later: its zones are in memory, hidden. */
static void db_start_scan(store_t *st, uint16_t vid, bool first) {
  zbits_t b;
  rcu_aux_read_lock();
  server_config_t *cfg = acquire_config_snapshot();
  dbvs_t *dv = dbvs_of(cfg);
  release_config_snapshot(cfg);
  rcu_aux_read_unlock();
  size_t n_scan = 0, n_none = 0;
  for (int i = 0; dv && i < dv->n; i++) {
    dv->v[i].scan = !dv->v[i].none && (first || held_has(dv->v[i].tag));
    n_scan += dv->v[i].scan;
    n_none += dv->v[i].none;
  }
  if (!first && dv && n_scan == 0) {
    free(dv);
    return;
  }
  bool ok = dv != NULL;
  if (ok && first && n_none) {
    X.held = malloc(n_none * sizeof(*X.held));
    ok = X.held != NULL;
    for (int i = 0; ok && i < dv->n; i++)
      if (dv->v[i].none) X.held[X.n_held++] = dv->v[i].tag;
  }
  if (!ok || !zs_copy(&b)) {
    free(dv);
    if (first) atomic_store_explicit(&X.dbj_hold, true, memory_order_release);       /* (no memory: the `d` copies are not restored and stay exempt from the GC for this run; later: the next pass tries again, pass_run() keeps them) */
    return;
  }
  if (!first) {                                       /* (the records of primaries that were becoming secondaries, as zs_build() at the start) */
    uint32_t cur = 0;
    for (int r = 1; r != 0;) {
      store_read_lock();
      for (int n = 0; n < 4096; n++) {
        store_zone_t z;
        if ((r = store_iter(st, &cur, &z)) == 0) break;
        if (r != 1 || z.view == vid || z.state != STORE_STATE_STORED || !(z.flags & STORE_F_NONSTORE)) continue;
        const char *const vn = store_view_name(st, z.view);
        const dbv_t *const hv = vn ? dbvs_find(dv, xfr_view_tag(vn)) : NULL;
        if (hv && hv->scan) ho_post(st, &z);
      }
      store_read_unlock();
      progress_stamp();
    }
  }
  uint64_t posted = 0, dropped = 0;
  for (size_t w = 0; w < b.nw; w++) {
    for (uint64_t bits = b.w[w]; bits; bits &= bits - 1) {
      const uint32_t zid = (uint32_t)(w * 64 + (size_t)__builtin_ctzll(bits));
      store_zone_t z;
      store_read_lock();
      const int gr = store_zone_get(st, zid, &z);
      store_read_unlock();
      if (gr != 0 || z.view != vid || z.state != STORE_STATE_STORED || !(z.flags & STORE_F_XFR)) continue;
      const size_t kl = strlen(z.name);
      uint32_t tag = 0;
      char kc = 0, zone[STORE_NAME_MAX + 2];
      xfr_state_t s;
      if (xfr_key_parse(z.name, kl, &tag, &kc, zone, sizeof(zone)) != 0 || kc != 'd' || xfr_state_decode(z.digest, sizeof(z.digest), &s) != 0 ||
          (s.kind != XFR_K_DB_SLAVE && s.kind != XFR_K_DB_CONSUMER))
        continue;
      const dbv_t *const dbv = dbvs_find(dv, tag);
      if (dbv ? !dbv->scan : !first) continue;
      const char *const view = dbv ? dbv->name : NULL;
      if (!view) {
        if (rec_delete(st, vid, z.name, kl, zid)) {
          atomic_fetch_add_explicit(&X.gc_deleted, 1, memory_order_relaxed);
          dropped++;
        }
        continue;
      }
      atomic_fetch_add_explicit(&X.dbj_posted, 1, memory_order_acq_rel);
      if (!db_ingest_xfr_restore_post(view, zone)) {
        atomic_fetch_sub_explicit(&X.dbj_posted, 1, memory_order_acq_rel);
        atomic_store_explicit(&X.dbj_hold, true, memory_order_release);   /* (no memory for the job: the copy waits for the loader's job, and no `d` copy is deleted this run) */
      } else {
        posted++;
      }
      progress_stamp();
    }
  }
  free(b.w);
  if (!first) {
    size_t n = 0;
    for (size_t i = 0; i < X.n_held; i++) {
      const dbv_t *const hv = dbvs_find(dv, X.held[i]);
      if (!hv || !hv->scan) X.held[n++] = X.held[i];
    }
    X.n_held = n;
  }
  free(dv);
  if (posted || dropped)
    syslog(LOG_INFO, "[Store] secondaries: %" PRIu64 " stored copy(ies) of database secondaries are restored by the ingest thread, %" PRIu64 " of a view that takes no database zones deleted",
           posted, dropped);
}

void xfr_store_db_job_done(void) {
  const uint64_t d = atomic_fetch_add_explicit(&X.dbj_done, 1, memory_order_acq_rel) + 1;
  if (d >= atomic_load_explicit(&X.dbj_posted, memory_order_acquire)) db_gone();   /* (the last one: the GC may judge the `d` copies now, R3) */
}

/* the `d` copy of (view, zone): STORED, of this module, its state readable and of a database kind */
bool xfr_store_db_copy(const char *view, const char *zone, int *kind, uint32_t *settings, uint64_t *identity) {
  store_t *st = atomic_load_explicit(&X.st, memory_order_acquire);
  const int vid = xfr_store_vid();
  char k[XFR_KEY_MAX + 1];
  const int kl = xfr_key_make(view, XFR_K_DB_SLAVE, zone, k, sizeof(k));
  if (!st || vid < 0 || kl < 0) return false;
  store_zone_t z;
  store_read_lock();
  const uint32_t zid = store_find(st, (uint16_t)vid, k, (size_t)kl);
  const bool got = zid != STORE_NONE && store_zone_get(st, zid, &z) == 0;
  store_read_unlock();
  xfr_state_t s;
  if (!got || z.state != STORE_STATE_STORED || !(z.flags & STORE_F_XFR) || xfr_state_decode(z.digest, sizeof(z.digest), &s) != 0 ||
      (s.kind != XFR_K_DB_SLAVE && s.kind != XFR_K_DB_CONSUMER))
    return false;
  *kind = s.kind;
  *settings = z.settings;
  *identity = s.identity;
  return true;
}

/* the `d` copy of (view, zone) is of no zone any more (4.4: the row was deleted, renamed or purged while the server was stopped): deleted when it is still the copy of that identity */
void xfr_store_db_copy_drop(const char *view, const char *zone, uint64_t identity) {
  store_t *st = atomic_load_explicit(&X.st, memory_order_acquire);
  const int vid = xfr_store_vid();
  char k[XFR_KEY_MAX + 1];
  const int kl = xfr_key_make(view, XFR_K_DB_SLAVE, zone, k, sizeof(k));
  if (!st || vid < 0 || kl < 0) return;
  store_zone_t z;
  store_read_lock();
  const uint32_t zid = store_find(st, (uint16_t)vid, k, (size_t)kl);
  const bool got = zid != STORE_NONE && store_zone_get(st, zid, &z) == 0;
  store_read_unlock();
  xfr_state_t s;
  if (!got || xfr_state_decode(z.digest, sizeof(z.digest), &s) != 0 || s.identity != identity) return;
  (void)rec_delete(st, (uint16_t)vid, k, (size_t)kl, z.zid);
  atomic_fetch_add_explicit(&X.restore_identity, 1, memory_order_relaxed);
  syslog(LOG_INFO, "[Store] the stored copy of database secondary zone '%s' (view '%s') is of no zone of the database now (the row was deleted, renamed or purged while the server was stopped): it is deleted",
         zone, view);
}

/* 4.4 / 3.3: the copy restored into a database secondary's new entry, before the ingest thread registers it (no tick, no transfer and no query can reach the entry yet, so it needs no
 * restore_pending).  The caller is the ingest thread (pinned in the auxiliary RCU, holding no lock); xfr_db_sid of the entry is set.  true: the copy is installed */
bool xfr_store_db_restore(zone_db_entry_t *e) {
  if (!e || e->source != ZONE_SRC_DB || !e->is_secondary || !xfr_store_active()) return false;
  return restore_do(e, false) == RS_RESTORED;
}

/* Round 3 (P1-B): a database primary that became a secondary starts with a copy of the primary's data (dns_db_ingest.c handover_copy(), xfr_take_any_serial set); it is stored as
 * the secondary's copy (the key and identity of XFR_K_DB_SLAVE: the GC, db_copy_current() and db_gone() take it as any copy of the zone), with XFR_SF_ANY_SERIAL, so that a restart
 * before the first transfer answers from it (availability first) and still takes the masters' first AXFR whatever its serial.  The write of a refresh's end, made as the one writer
 * of the entry (is_transferring); a refresh that holds it already ends with its own write, and a failure of it finds no copy: the write is put off to the restore thread's next pass
 * (xfr_store_retry).  The caller is the ingest thread after the commit (pinned in the auxiliary RCU, no lock held).  No store (store none): nothing. */
static void db_handover_write(store_t *st, uint16_t vid, zone_db_entry_t *e, time_t now) {
  /* (review L6) the copy is written only while it is what the zone holds: a transfer that came in since the commit (the first refresh is at once) cleared xfr_take_any_serial and wrote the
   * masters' version with its own end; this write would be the older one (and, with the flag, a copy that takes any serial again after a restart) */
  const zone_x_t *const hx = zone_x(e);
  if (hx && atomic_load_explicit(&hx->xfr_take_any_serial, memory_order_acquire)) after_refresh_pinned(st, vid, e, XFR_OUT_TRANSFERRED, now);
}
/* the same for a caller that holds is_transferring (a stored primary that became a secondary: no transfer may start before its record has changed too) */
void xfr_store_db_handover_claimed(zone_db_entry_t *e) {
  store_t *st = atomic_load_explicit(&X.st, memory_order_acquire);
  const int vid = xfr_store_vid();
  if (st && vid >= 0 && e) db_handover_write(st, (uint16_t)vid, e, time(NULL));
}
void xfr_store_db_handover(zone_db_entry_t *e) {
  store_t *st = atomic_load_explicit(&X.st, memory_order_acquire);
  const int vid = xfr_store_vid();
  if (!st || vid < 0 || !e) return;
  const time_t now = time(NULL);
  bool idle = false;
  if (!atomic_compare_exchange_strong_explicit(&e->is_transferring, &idle, true, memory_order_acq_rel, memory_order_relaxed)) {
    zone_x_t *const x = zone_x_need(e);
    if (x) {
      atomic_store_explicit(&x->xfr_store_retry_at, now, memory_order_relaxed);
      atomic_store_explicit(&x->xfr_store_retry, XFR_OUT_TRANSFERRED, memory_order_release);
      ask_pass();
    }
    return;
  }
  db_handover_write(st, (uint16_t)vid, e, now);
  atomic_store_explicit(&e->is_transferring, false, memory_order_release);
}

/* ------------------------------------------------------------------------------------------------------------- */
/* 0.8 B3: the zones of the feeds of other servers                                                                  */
/* ------------------------------------------------------------------------------------------------------------- */

static bool repl_store(store_t **st, uint16_t *vid) {
  *st = atomic_load_explicit(&X.st, memory_order_acquire);
  *vid = (uint16_t)xfr_store_vid();
  return *st && xfr_store_active();
}
void xfr_store_room_again(void) { atomic_store_explicit(&X.repl_room, true, memory_order_release); }
bool xfr_store_replica_room(void) { return atomic_load_explicit(&X.repl_room, memory_order_relaxed) && atomic_exchange(&X.repl_room, false); }
bool xfr_store_replicas_on(void) { return xfr_store_active(); }
bool xfr_store_replicas_tried(void) {
  pthread_mutex_lock(&X.mu);
  const bool r = !X.thr_started || X.first_done;
  pthread_mutex_unlock(&X.mu);
  return r;
}
xfr_repl_sub_t *xfr_store_replica_subs(size_t *n) {
  *n = X.n_repl_sub;
  return X.repl_sub;
}

bool xfr_store_replica_look(zone_db_entry_t *e, xfr_repl_copy_t *o) {
  store_t *st;
  uint16_t vid;
  xinfo_t xi;
  store_zone_t z;
  xfr_state_t s;
  if (!repl_store(&st, &vid) || !entry_info_now(e, &xi) || rec_get(st, vid, &xi, &z) != 0) return false;
  const bool mine = repl_mine(&z, &xi, &s);
  *o = (xfr_repl_copy_t){ .image = z.state == STORE_STATE_STORED, .still = s.flags & XFR_SF_STILL, .mine = mine, .useless = atomic_load_explicit(&zone_xr(e)->xfr_copy_unread, memory_order_relaxed),
                          .serial = z.serial, .last_ok = (time_t)s.last_ok };
  return true;
}

int xfr_store_replica_put(zone_db_entry_t *e, bool still) {
  store_t *st;
  uint16_t vid;
  xinfo_t xi;
  if (!repl_store(&st, &vid)) return -ENOENT;
  if (!entry_info_now(e, &xi)) {
    if (!view_nokey(zone_vname(e))) note_unstorable(e, "its name is longer than 245 octets");
    return -EFBIG;
  }
  xi.still = still;
  const int r = put_image(st, vid, e, &xi, time(NULL));
  if (r == 0) (void)store_journal_wait(st, 4);
  return r;
}

int xfr_store_replica_mark(zone_db_entry_t *e, uint32_t serial, time_t last_ok, bool still) {
  store_t *st;
  uint16_t vid;
  xinfo_t xi;
  store_zone_t z;
  xfr_state_t s;
  if (!repl_store(&st, &vid) || !entry_info_now(e, &xi)) return -ENOENT;
  const int r = rec_get(st, vid, &xi, &z);
  if (r != 0) return r;
  if (xfr_state_decode(z.digest, sizeof(z.digest), &s) != 0 || s.kind != XFR_K_REPLICA) return -EBADMSG;
  if (xi.identity) s.identity = xi.identity;
  s.flags = (uint8_t)(still ? s.flags | XFR_SF_STILL : s.flags & ~XFR_SF_STILL);
  xfr_state_set_times(&s, last_ok, 0);
  return put_state(st, vid, e, &xi, serial, &s);
}

int xfr_store_replica_sub(const char *view, const char *feed, time_t last_ok, const xfr_repl_list_t *list) {
  store_t *st;
  uint16_t vid;
  char k[XFR_KEY_MAX + 1];
  const int kl = xfr_key_make(view, XFR_K_REPL_SUB, feed, k, sizeof(k));
  if (!repl_store(&st, &vid) || kl < 0 || view_nokey(view)) return -ENOENT;
  if (xs_unbulk(st) < 0) return -EAGAIN;
  if (last_ok == 0) {
    const int r = store_delete_name(st, vid, k, (size_t)kl);
    return r == -ENOENT ? 0 : r;
  }
  xfr_state_t s = { .kind = XFR_K_REPL_SUB };
  if (list) memcpy(&s.identity, list->id, sizeof(s.identity));
  if (list && list->ok > 0) s.last_attempt = (uint32_t)list->ok;
  store_meta_t m = { .flags = STORE_F_XFR, .stamp_time = (uint64_t)time(NULL) };
  xfr_state_set_times(&s, last_ok, 0);
  xfr_state_encode(&s, m.digest);
  return store_set_known(st, vid, k, (size_t)kl, &m, NULL);
}

/* the delete itself, with the lock of the key: a write comes before the look or after the delete */
static int repl_delete(store_t *st, uint16_t vid, const char *view, const char *zone, const char *key, size_t klen, bool (*goes)(void *, const char *, bool), void *ud) {
  if (xs_unbulk(st) < 0) return -EAGAIN;
  pthread_mutex_t *const cl = copy_lock(key, klen);
  const bool go = replica_copy_goes(view, zone, goes, ud);
  const int r = !go ? 0 : XFR_DEL_FAIL() ? -EIO : store_delete_name(st, vid, key, klen);
  pthread_mutex_unlock(cl);
  return !go ? 0 : r == 0 || r == -ENOENT ? 1 : r;
}
int xfr_store_replica_delete(const char *view, const char *zone, bool (*goes)(void *, const char *, bool), void *ud) {
  store_t *st;
  uint16_t vid;
  char k[XFR_KEY_MAX + 1];
  const int kl = xfr_key_make(view, XFR_K_REPLICA, zone, k, sizeof(k));
  return repl_store(&st, &vid) && kl > 0 && !view_nokey(view) ? repl_delete(st, vid, view, zone, k, (size_t)kl, goes, ud) : 1;
}
int xfr_store_replica_commit(void) {
  store_t *st;
  uint16_t vid;
  return !repl_store(&st, &vid) ? 0 : store_start_pending(st) ? -EAGAIN : store_commit(st);
}

bool xfr_store_replica_restore(zone_db_entry_t *e) { return xfr_store_active() && restore_do(e, false) == RS_RESTORED; }

static bool stopping(void) {
  pthread_mutex_lock(&X.mu);
  const bool r = X.stop;
  pthread_mutex_unlock(&X.mu);
  return r;
}
static void repl_sweep(store_t *st, uint16_t vid) {
  uint32_t cur = 0;
  uint64_t n = 0;
  for (int r = 1; r != 0 && !stopping();) {
    store_zone_t z = { 0 };
    char kc, zone[STORE_NAME_MAX + 2], view[KARIDNS_VIEW_NAME_MAX] = "";
    uint32_t tag;
    bool found = false, feeds = false;
    store_read_lock();
    for (int k = 0; k < 4096 && !found && (r = store_iter(st, &cur, &z)) != 0; k++) found = r == 1 && z.view == vid && xfr_repl_key_parse(z.name, strlen(z.name), &tag, &kc, zone, sizeof(zone)) == 0;
    store_read_unlock();
    progress_stamp();
    if (!found) continue;
    rcu_aux_read_lock();
    const server_config_t *const cfg = acquire_config_snapshot();
    for (const view_config_t *v = cfg ? cfg->views : NULL; v && !view[0]; v = v->next) {
      if (!v->name || xfr_view_tag(v->name) != tag) continue;
      snprintf(view, sizeof(view), "%s", v->name);
      feeds = v->replicates;
    }
    rcu_aux_read_unlock();
    if (kc == 's' ? feeds : feeds && !replica_is_local(view, zone)) continue;
    if (kc == 's' ? store_delete_name(st, vid, z.name, strlen(z.name)) == 0 : repl_delete(st, vid, view, zone, z.name, strlen(z.name), NULL, NULL) == 1) n++;
  }
  if (n) syslog(LOG_NOTICE, "[Store] %" PRIu64 " stored record(s) of feeds of other servers are deleted: no `replicate` of this configuration has them, or something else has the name", n);
}

uint64_t xfr_store_replicas_gen(void) { return atomic_load_explicit(&X.repl_gen, memory_order_acquire); }
void xfr_store_replicas_sweep(void) {
  store_t *st;
  uint16_t vid;
  if (repl_store(&st, &vid)) repl_sweep_soon(st, vid);
}
static void repl_sweep_soon(store_t *st, uint16_t vid) {
  if (!writes_off(st)) {
    repl_sweep(st, vid);
    return;
  }
  atomic_store_explicit(&X.sweep_want, true, memory_order_release);      /* (the deletes: after the checkpoint of the start, before the first pass that writes) */
  (void)xs_unbulk(st);
  retry_ask();
}

/* One copy, or one record of a feed, as the walk of the start finds it */
typedef struct { uint32_t tag, last_ok; uint64_t identity; char *zone; } rcopy_t;
typedef struct { rcopy_t *a; size_t n, cap; xfr_repl_sub_t *s; size_t ns, scap; } rwalk_t;

static bool rwalk_add(rwalk_t *w, uint32_t tag, char kc, const char *zone, const xfr_state_t *s) {
  if (kc == 's' && s->kind == XFR_K_REPL_SUB && strlen(zone) <= sizeof(w->s->feed)) {
    if (w->ns == w->scap) {
      xfr_repl_sub_t *const n = realloc(w->s, (w->scap ? w->scap * 2 : 16) * sizeof(*n));
      if (!n) return false;
      w->s = n;
      w->scap = w->scap ? w->scap * 2 : 16;
    }
    xfr_repl_sub_t *const o = &w->s[w->ns++];
    *o = (xfr_repl_sub_t){ .tag = tag, .last_ok = (time_t)s->last_ok, .list.ok = (time_t)s->last_attempt };
    memcpy(o->list.id, &s->identity, sizeof(o->list.id));
    snprintf(o->feed, sizeof(o->feed), "%.*s", (int)strlen(zone) - 1, zone);
    return true;
  }
  if (kc != 'r' || s->kind != XFR_K_REPLICA) return true;
  if (w->n == w->cap) {
    rcopy_t *const n = realloc(w->a, (w->cap ? w->cap * 2 : 1024) * sizeof(*n));
    if (!n) return false;
    w->a = n;
    w->cap = w->cap ? w->cap * 2 : 1024;
  }
  w->a[w->n] = (rcopy_t){ .tag = tag, .last_ok = s->last_ok, .identity = s->identity, .zone = strdup(zone) };
  return w->a[w->n].zone && ++w->n;
}

/* the feed of a copy: one of the configuration, or one that has a record; NULL: nobody knows it any more */
static const char *rwalk_feed(const rwalk_t *w, const view_config_t *v, const rcopy_t *c) {
  for (const replicate_t *r = v->replicates; r; r = r->next) if (xfr_identity(XFR_K_REPLICA, c->zone, v->name, r->name, 0) == c->identity) return r->name;
  for (size_t i = 0; i < w->ns; i++) if (w->s[i].tag == c->tag && xfr_identity(XFR_K_REPLICA, c->zone, v->name, w->s[i].feed, 0) == c->identity) return w->s[i].feed;
  return NULL;
}

/* The copies of a view get their entries, without data and all in one snapshot.  false: no memory */
static bool rwalk_view(const rwalk_t *w, const server_config_t *cfg, const view_config_t *v, size_t *made) {
  const uint32_t tag = xfr_view_tag(v->name);
  zone_db_entry_t **const e = calloc(w->n + 1, sizeof(*e));
  uint8_t *const held = calloc(w->n + 1, 1);
  size_t n = 0;
  bool ok = e && held;
  for (size_t i = 0; ok && i < w->n; i++) {
    if (w->a[i].tag != tag) continue;
    ok = (e[n] = replica_entry_new(cfg, v->name, w->a[i].zone, rwalk_feed(w, v, &w->a[i]))) != NULL;
    if (ok) zone_restore_pending_mark(e[n++]);
  }
  const replica_change_t c = { .view = v->name, .add = e, .nadd = n, .held = held };
  if (ok && n) ok = snapshot_apply_replicas(&c) == 0;
  for (size_t i = 0; i < n; i++) {
    if (!ok || held[i] != REPLICA_NAME_FREE) free_zone_db_entry(e[i]);      /* (its copy is the sweep's) */
    else (*made)++;
  }
  free(e);
  free(held);
  return ok;
}

void xfr_store_replicas_start(const server_config_t *cfg) {
  store_t *st;
  uint16_t vid;
  rwalk_t w = { 0 };
  bool ok = true;
  size_t made = 0;
  if (cfg_has_replicate(cfg) && repl_store(&st, &vid)) {
    uint32_t cur = 0;
    for (int r = 1; ok && r != 0;) {
      store_zone_t z;
      xfr_state_t s;
      store_read_lock();
      for (int k = 0; k < 4096 && ok && (r = store_iter(st, &cur, &z)) != 0; k++) {
        char kc, zone[STORE_NAME_MAX + 2];
        uint32_t tag;
        if (r == 1 && z.view == vid && xfr_repl_key_parse(z.name, strlen(z.name), &tag, &kc, zone, sizeof(zone)) == 0 && xfr_state_decode(z.digest, sizeof(z.digest), &s) == 0)
          ok = rwalk_add(&w, tag, kc, zone, &s);
      }
      store_read_unlock();
    }
    (void)xfr_store_config_check(cfg);                /* (which views have no copies of their own) */
    for (const view_config_t *v = cfg->views; ok && v; v = v->next) if (v->name && v->replicates && !view_nokey(v->name)) ok = rwalk_view(&w, cfg, v, &made);
    if (!ok) syslog(LOG_ERR, "[Store] out of memory for the stored copies of the zones of other servers' feeds: they are fetched again");
    else if (made) syslog(LOG_NOTICE, "[Store] %zu zone(s) of other servers' feeds have a stored copy", made);
  }
  for (size_t i = 0; i < w.n; i++) free(w.a[i].zone);
  free(w.a);
  pthread_mutex_lock(&X.mu);
  free(X.repl_sub);
  X.repl_sub = w.s;
  X.n_repl_sub = w.ns;
  atomic_store_explicit(&X.repl_gen, cfg->generation, memory_order_release);
  X.repl_known = true;
  pthread_cond_broadcast(&X.cv);
  pthread_mutex_unlock(&X.mu);
}

/* ------------------------------------------------------------------------------------------------------------- */
/* the core                                                                                                        */
/* ------------------------------------------------------------------------------------------------------------- */

void xfr_store_want(bool on) { atomic_store_explicit(&g_xfr_store_mode, on ? XFRM_WANTED : XFRM_OFF, memory_order_release); }

/* every pending bit of the current snapshot is cleared (no restore will run for them) */
static uint64_t clear_all_pending(void) {
  uint64_t n = 0;
  zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
  if (!snap) return 0;
  rcu_aux_read_lock();
  for (size_t v = 0; v < snap->view_count; v++) {
    size_t count = 0;
    zdir_elem_t *const *list = zdir_tick_list(&snap->views[v], &count);
    for (size_t i = 0; i < count; i++) {
      zone_db_entry_t *e = zdir_entry(list[i]);
      if (e && zone_restore_pending_clear(e)) n++;
    }
  }
  rcu_aux_read_unlock();
  release_zone_snapshot(snap);
  return n;
}

void xfr_store_core_off(void) {
  atomic_store_explicit(&g_xfr_store_mode, XFRM_OFF, memory_order_release);
  (void)clear_all_pending();
}

#ifdef KARIDNS_TEST_EVICT
/* KARIDNS_TEST_XFR_PUT_FAIL: the next n appends of an image record find the disk full inside the store (store_put_ex() runs: its cleaner pass, its retry and NO_DEGRADE are what is tested,
 * #203 review; before, the knob returned -ENOSPC without calling the store).  The server of this test has no database: every image record it appends is a secondary's copy */
static int test_append_fault(uint64_t reclen) {
  (void)reclen;
  long pf = atomic_load_explicit(&X.put_fail, memory_order_relaxed);
  while (pf > 0 && !atomic_compare_exchange_weak_explicit(&X.put_fail, &pf, pf - 1, memory_order_relaxed, memory_order_relaxed)) {}
  return pf > 0 ? -ENOSPC : 0;
}
static void read_test_knobs(void) {
  const char *pf = getenv("KARIDNS_TEST_XFR_PUT_FAIL");
  atomic_store_explicit(&X.put_fail, pf ? strtol(pf, NULL, 10) : 0, memory_order_relaxed);
  if (pf) store_test_append_fault = test_append_fault;
  const char *rc = getenv("KARIDNS_TEST_XFR_RX_CAP");      /* (the cap on the settings received from primaries in settings.dat, R1: 0 keeps none, the R2 way) */
  if (rc && *rc) db_store_test_rx_cap_ids = strtoll(rc, NULL, 10);
  const char *kz = getenv("KARIDNS_TEST_XFR_KILL_BEFORE_PUT");
  snprintf(X.kill_zone, sizeof(X.kill_zone), "%s", kz ? kz : "");
  const char *li = getenv("KARIDNS_TEST_STALE_LOG_INTERVAL");
  X.log_interval = li ? (unsigned)strtoul(li, NULL, 10) : 0;
  const char *hm = getenv("KARIDNS_TEST_XFR_RESTORE_HOLD_MS");
  X.hold_ms = hm ? (unsigned)strtoul(hm, NULL, 10) : 0;
  const char *nm = getenv("KARIDNS_TEST_XFR_RESTORE_NET_MS");
  X.net_ms = nm ? (unsigned)strtoul(nm, NULL, 10) : 0;
}
#define read_test_knobs_call() read_test_knobs()
#else
#define read_test_knobs_call() ((void)0)
#endif

bool xfr_store_core_start(store_t *st, bool quarantined) {
  read_test_knobs_call();
  if (!st) {
    xfr_store_core_off();
    return false;
  }
  int vid = store_view_id(st, KARIDNS_XFR_STORE_VIEW);
  if (vid < 0) vid = store_view_add(st, KARIDNS_XFR_STORE_VIEW);     /* (D8: at the core start, before the views of the database) */
  if (vid < 0) {
    syslog(LOG_ERR, "[Store] no room for the view '%s' of the secondaries' copies in the store (%d views at most): the secondaries are kept in memory only (xfr.unstorable)",
           KARIDNS_XFR_STORE_VIEW, STORE_MAX_VIEWS);
    atomic_fetch_add_explicit(&X.unstorable, 1, memory_order_relaxed);
    xfr_store_core_off();
    return false;
  }
  atomic_store_explicit(&X.zs_built, false, memory_order_release);      /* (zs_build() of this start, the restore thread) */
  atomic_store_explicit(&X.st, st, memory_order_release);
  atomic_store_explicit(&X.vid, vid, memory_order_release);
  X.quarantined = quarantined;
  X.t0_ms = dns_mono_ms();
  X.stop = false;
  {
    rcu_aux_read_lock();
    server_config_t *const cfg = acquire_config_snapshot();
    X.repl_known = !cfg_has_replicate(cfg);           /* (else the restore thread waits for xfr_store_replicas_start()) */
    release_config_snapshot(cfg);
    rcu_aux_read_unlock();
  }
  atomic_store_explicit(&X.repl_any, false, memory_order_relaxed);
  atomic_store_explicit(&X.sweep_want, false, memory_order_relaxed);
  X.req_gen = 1;                                      /* (the start pass) */
  X.done_gen = 0;
  progress_stamp();                                   /* R2': the time the open took is not counted */
  /* the secondaries that start without their copy, counted before the restore thread runs: its start pass clears their marks (every way out of a
   * restore does), and on an empty store it took a millisecond, before the count was read here: the line below was missing (flake 149) */
  const uint64_t pend = atomic_load_explicit(&g_xfr_pending, memory_order_relaxed);
  if (pthread_create(&X.thr, NULL, restore_thread, NULL) != 0) {
    syslog(LOG_ERR, "[Store] the restore thread of the secondaries' copies cannot be started; the secondaries are kept in memory only");
    atomic_store_explicit(&X.st, NULL, memory_order_release);
    atomic_store_explicit(&X.vid, -1, memory_order_release);
    xfr_store_core_off();
    return false;
  }
  X.thr_started = true;
  if (quarantined && pend > 0)
    syslog(LOG_ERR, "[Store] (store.open) secondaries: the store was quarantined: %" PRIu64 " secondary zone(s) start without their copy (and their expire clock: counted from the file or the first transfer)", pend);
  atomic_store_explicit(&g_xfr_ops, &g_ops, memory_order_release);
  atomic_store_explicit(&g_xfr_store_mode, XFRM_ACTIVE, memory_order_release);
  return true;
}

static bool wait_start_over(void) {                   /* (X.mu held) */
  return X.first_done && X.req_gen == X.done_gen &&
         atomic_load_explicit(&X.dbj_done, memory_order_acquire) >= atomic_load_explicit(&X.dbj_posted, memory_order_acquire);
}
bool xfr_store_secondaries_tried(void) {
  pthread_mutex_lock(&X.mu);
  const bool r = X.thr_started ? wait_start_over() : atomic_load_explicit(&g_xfr_store_mode, memory_order_acquire) != XFRM_WANTED;
  pthread_mutex_unlock(&X.mu);
  return r;
}
#ifdef KARIDNS_UNIT_TEST
size_t xfr_store_test_late(void) {
  size_t n = 0;
  pthread_mutex_lock(&X.mu);
  for (const late_t *l = X.late; l; l = l->next) n++;
  pthread_mutex_unlock(&X.mu);
  return n;
}
/* a write was put off, and the pass that makes it is not over (false: also when it waits for a transfer that runs) */
bool xfr_store_test_put_off(void) {
  pthread_mutex_lock(&X.mu);
  const bool r = X.thr_started && (X.late || X.req_gen != X.done_gen || (atomic_load(&X.retry_want) && !atomic_load(&X.retry_pace)));
  pthread_mutex_unlock(&X.mu);
  return r;
}
#endif
void xfr_store_wait_start(unsigned budget_ms) {
  if (!X.thr_started) return;
  struct timespec ts;
  clock_gettime(CLOCK_REALTIME, &ts);
  ts.tv_sec += budget_ms / 1000;
  ts.tv_nsec += (long)(budget_ms % 1000) * 1000000L;
  if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
  pthread_mutex_lock(&X.mu);
  /* (the first pass restores the catalog zones and makes their members, and every snapshot rebuild that makes entries asks for another pass: the members' copies are restored by those.
   * Done is every asked pass done, req_gen == done_gen, not only the first, so that the members answer too when the workers start; a reconfiguration that comes meanwhile is waited for
   * inside the budget as well.  The first pass only gives the copies of the database secondaries to the ingest thread: its jobs are waited for too (the last one asks for a pass, which wakes this
   * thread).  Without them the parent zone, which a query finds in the store at once, answered NXDOMAIN for the names of a secondary below it, flake 164) */
  while (!wait_start_over() && !X.stop)
    if (pthread_cond_timedwait(&X.cv, &X.mu, &ts) != 0) break;
  const bool done = wait_start_over();
  pthread_mutex_unlock(&X.mu);
  if (!done)
    syslog(LOG_NOTICE, "[Store] secondaries: the restore of the stored copies takes longer than %u ms; it goes on in the background (the zones that wait answer from their file, or not yet)", budget_ms);
}

void xfr_store_stop(void) {
  atomic_store_explicit(&g_xfr_ops, NULL, memory_order_release);
  if (!X.thr_started) return;
  pthread_mutex_lock(&X.mu);
  X.stop = true;
  pthread_cond_broadcast(&X.cv);
  pthread_mutex_unlock(&X.mu);
  pthread_join(X.thr, NULL);
  for (late_t *l = late_take(), *nx; l; l = nx) {     /* (the next start finds these copies as this one did) */
    nx = l->next;
    free(l);
  }
  free(X.held);
  X.held = NULL;
  X.n_held = 0;
  atomic_store_explicit(&X.db_known, false, memory_order_relaxed);
  X.thr_started = false;
  atomic_store_explicit(&g_xfr_store_mode, XFRM_OFF, memory_order_release);
}

bool xfr_restore_stuck(void) {
  if (atomic_load_explicit(&g_xfr_pending, memory_order_relaxed) == 0) return false;
  const int64_t p = atomic_load_explicit(&g_xfr_restore_progress_ms, memory_order_acquire);
  const int64_t allow = atomic_load_explicit(&X.item_allow_ms, memory_order_relaxed);   /* (the item in work: a big image) */
#ifdef KARIDNS_TEST_EVICT
  if (X.net_ms) return dns_mono_ms() - p > (int64_t)X.net_ms + allow;
#endif
  return dns_mono_ms() - p > XFR_RESTORE_NET_MS + allow;
}

void xfr_restore_note_timeouts(uint64_t n) {
  if (!n) return;
  atomic_fetch_add_explicit(&X.restore_timeouts, n, memory_order_relaxed);
  syslog(LOG_ERR, "[Store] the restore of the stored secondaries made no progress for 30 s; %" PRIu64 " zone(s) refresh without their stored copy (xfr.restore_timeouts)", n);
  progress_stamp();
}

/* ------------------------------------------------------------------------------------------------------------- */
/* zonestatus, counters                                                                                            */
/* ------------------------------------------------------------------------------------------------------------- */

/* The copy of a zone of a feed and what the feed has now */
static const char *replica_copy_is(const zone_db_entry_t *e, uint32_t serial) {
  if (e->source != ZONE_SRC_REPLICA || atomic_load_explicit(&zone_xr(e)->replica_held, memory_order_acquire)) return "";
  const uint8_t is = atomic_load_explicit(&zone_xr(e)->replica_is, memory_order_relaxed);
  if (is == REPLICA_IS_UNKNOWN) return "; the feed has not said yet since the start whether this is its version";
  return is == REPLICA_IS_OLD || serial != atomic_load_explicit(&e->serial, memory_order_relaxed) ? ", not the version that the feed has now" : "";
}

size_t xfr_store_zonestatus(zone_db_entry_t *e, const server_config_t *cfg, char *out, size_t cap) {
  if (!e || !cap || !e->is_secondary) return 0;
  size_t o = 0;
#define APP(...) do { int n_ = snprintf(out + o, cap - o, __VA_ARGS__); if (n_ > 0) o = (size_t)n_ >= cap - o ? cap - 1 : o + (size_t)n_; } while (0)
  store_t *st = atomic_load_explicit(&X.st, memory_order_acquire);
  const int vid = xfr_store_vid();
  if (atomic_load_explicit(&e->restore_pending, memory_order_acquire)) {
    APP("Store: restore pending\n");
  } else if (!st || vid < 0) {
    APP("Store: off\n");
  } else {
    xinfo_t xi;
    store_zone_t z;
    char ts[40];
    if (view_nokey(zone_vname(e))) APP("Store: not kept (the view's name has the store tag of another view: see the log)\n");
    else if (!entry_info_now(e, &xi)) APP("Store: not kept (the name is too long)\n");
    else if (rec_get(st, (uint16_t)vid, &xi, &z) != 0 || z.state != STORE_STATE_STORED) APP("Store: no copy\n");
    else {
      fmt_utc((time_t)z.stamp_time, ts, sizeof(ts));
      /* P4 (R1): whether the settings the primary sent are kept with the copy (settings.dat), or a restart asks for the whole zone to get them again (R2) */
      xfr_state_t rs;
      const bool sok = xfr_state_decode(z.digest, sizeof(z.digest), &rs) == 0;
      const char *rx = !sok ? "" : rs.rx_settings ? ", the settings of the primary kept" : (rs.flags & XFR_SF_RX_LOST) ? ", the settings of the primary not kept (a restart asks for the whole zone)" : "";
      const zone_x_t *const ux = zone_x(e);
      if (ux && atomic_load_explicit(&ux->xfr_copy_unread, memory_order_relaxed))      /* (restore_do(): never a copy that was stored since) */
        APP("Store: a copy that could not be used (the log says why), serial %u, %u bytes, saved %s; kept until the zone is stored again\n", z.serial, z.img_len, ts);
      else APP("Store: copy serial %u, %u bytes, saved %s%s%s\n", z.serial, z.img_len, ts, rx, replica_copy_is(e, z.serial));
    }
  }
  char a[40], b[40], c[40];
  xfr_state_t s;
  bool failed = false;
  time_t attempt = 0;
  if (st && vid >= 0) {
    xinfo_t xi;
    store_zone_t z;
    if (entry_info_now(e, &xi) && rec_get(st, (uint16_t)vid, &xi, &z) == 0 && xfr_state_decode(z.digest, sizeof(z.digest), &s) == 0) {
      failed = (s.flags & XFR_SF_FAILED) != 0;
      attempt = (time_t)s.last_attempt;
    }
  }
  const time_t last_ok = atomic_load_explicit(&e->last_successful_transfer, memory_order_acquire);
  const time_t deadline = zone_expire_deadline(e);
  fmt_utc(last_ok, a, sizeof(a));
  fmt_utc(attempt, b, sizeof(b));
  fmt_utc(deadline, c, sizeof(c));
  if (e->source == ZONE_SRC_REPLICA) {                /* (0.8 B3: who asks for it is said by repl_sub_zonestatus(); a zone alone has no attempts) */
    const time_t held = (time_t)atomic_load_explicit(&zone_xr(e)->replica_held, memory_order_acquire);
    fmt_utc(held, b, sizeof(b));
    if (held) APP("Held-over: since %s, until a feed has the zone, every feed of the view has said that it does not, or it expires\n", b);
    APP("Last-refresh: %s  Expires: %s\n", a, c);
  } else {
    APP("Last-refresh: %s  Last-attempt: %s%s  Expires: %s\n", a, b, failed ? " (failed)" : "", c);
  }
  const time_t now = time(NULL);
  if (deadline > 0 && now > deadline) {
    const zone_config_t *zc = e->is_catalog_member ? NULL : zone_entry_config((server_config_t *)cfg, e);
    const uint32_t lim = zone_secondary_stale_max(cfg, zc, zone_vname(e));
    char d[32], l[32];
    fmt_dur(now - deadline, d, sizeof(d));
    if (zone_expired_serves_stale(cfg, zc, zone_vname(e), deadline, now)) {
      APP("Expired: since %s (%s), serving stale data (serve-stale)\n", c, d);
    } else {
      fmt_dur(lim, l, sizeof(l));
      if (cfg && cfg->serve_stale && lim) APP("Expired: since %s (%s), answering SERVFAIL (secondary-stale-max %s reached)\n", c, d, l);
      else APP("Expired: since %s (%s), answering SERVFAIL (serve-stale no)\n", c, d);
    }
  }
#undef APP
  return o;
}

void xfr_store_expired(uint64_t *expired, uint64_t *stale, uint64_t *servfail) {
  *expired = atomic_load_explicit(&X.expired_zones, memory_order_relaxed);
  *stale = atomic_load_explicit(&X.expired_stale, memory_order_relaxed);
  *servfail = atomic_load_explicit(&X.expired_servfail, memory_order_relaxed);
}

void xfr_store_counters(xfr_store_counters_t *o) {
  memset(o, 0, sizeof(*o));
  store_t *st = atomic_load_explicit(&X.st, memory_order_acquire);
  const int vid = xfr_store_vid();
  o->vid = vid;
  if (st && vid >= 0 && vid < STORE_MAX_VIEWS) {
    store_stats_t ss;
    store_stats(st, &ss);
    o->records = ss.views[vid].known + ss.views[vid].stored;
    o->image_bytes = ss.views[vid].image_bytes;
  }
  o->puts = atomic_load(&X.puts);
  o->puts_uptodate = atomic_load(&X.puts_uptodate);
  o->put_nospc = atomic_load(&X.put_nospc);
  o->put_errors = atomic_load(&X.put_errors);
  o->state_writes = atomic_load(&X.state_writes);
  o->state_stale = atomic_load(&X.state_stale);
  o->state_skipped = atomic_load(&X.state_skipped);
  o->orphans_deleted = atomic_load(&X.orphans_deleted);
  o->unstorable = atomic_load(&X.unstorable);
  o->restored = atomic_load(&X.restored);
  o->restored_expired = atomic_load(&X.restored_expired);
  o->file_won = atomic_load(&X.file_won);
  o->restore_bad = atomic_load(&X.restore_bad);
  o->restore_identity = atomic_load(&X.restore_identity);
  o->restore_pending = atomic_load(&g_xfr_pending);
  o->restore_ms = atomic_load(&X.restore_ms);
  o->restore_timeouts = atomic_load(&X.restore_timeouts);
  o->gc_deleted = atomic_load(&X.gc_deleted);
  o->stale_capped = atomic_load(&X.stale_capped);
  o->expired_zones = atomic_load(&X.expired_zones);
  o->expired_stale = atomic_load(&X.expired_stale);
  o->expired_servfail = atomic_load(&X.expired_servfail);
  o->stale_answers = atomic_load(&g_secondary_stale_answers);
  o->expire_events = atomic_load(&X.expire_events);
  db_store_rx_stats(&o->rx_texts, &o->rx_bytes, &o->rx_capped);
  o->rx_restored = atomic_load(&X.rx_restored);
  o->rx_lost = atomic_load(&X.rx_lost);
}

/* ------------------------------------------------------------------------------------------------------------- */
/* D9: the expired secondaries (the control thread's tick)                                                         */
/* ------------------------------------------------------------------------------------------------------------- */

#define XFR_HOURLY_PICK 20
static struct {
  uint64_t expired, stale, servfail;
  time_t oldest_since;
  char oldest_zone[256], oldest_view[64];
  zone_db_entry_t *hourly[XFR_HOURLY_PICK];
  bool hourly_serving[XFR_HOURLY_PICK];
  uint32_t hourly_lim[XFR_HOURLY_PICK];
  unsigned nhourly;
  time_t ev_window;
  unsigned ev_count;
  uint64_t suppressed;
  time_t summary_at;
} E;

#ifdef KARIDNS_TEST_EVICT
static unsigned hourly_s(void) { return X.log_interval ? X.log_interval : XFR_HOURLY_S; }
#else
static unsigned hourly_s(void) { return XFR_HOURLY_S; }
#endif

/* the per-zone events (expired, stale-limit, refreshed): at most XFR_EVENTS_PER_MIN a minute, the rest counted for the summary */
static bool event_ok(time_t now) {
  if (now - E.ev_window >= 60) {
    E.ev_window = now;
    E.ev_count = 0;
  }
  if (E.ev_count >= XFR_EVENTS_PER_MIN) {
    E.suppressed++;
    return false;
  }
  E.ev_count++;
  return true;
}

void xfr_expiry_begin(time_t now) {
  (void)now;
  E.expired = E.stale = E.servfail = 0;
  E.oldest_since = 0;
  E.nhourly = 0;
}

void xfr_expiry_entry(zone_db_entry_t *e, const server_config_t *cfg, time_t now) {
  const time_t deadline = zone_expire_deadline(e);
  const bool expired = deadline > 0 && now > deadline;
  zone_x_t *x = expired ? zone_x_need(e) : zone_x(e);
  if (!x) return;
  if (!expired) {
    if (x->exp_state != 0) {                          /* the first successful refresh after it was expired */
      if (event_ok(now)) {
        char d[32];
        fmt_dur(now - x->exp_since, d, sizeof(d));
        kdns_logc(LOGC_GENERAL, LOG_NOTICE, "[Zone] secondary-expired: refreshed zone '%s' view '%s' serving again, serial %u, was expired for %s", e->domain, zone_vname(e),
                  atomic_load_explicit(&e->serial, memory_order_relaxed), d);
      }
      x->exp_state = 0;
      x->exp_since = 0;
    }
    x->exp_stopped = false;
    return;
  }
  const zone_config_t *zc = e->is_catalog_member ? NULL : zone_entry_config((server_config_t *)cfg, e);
  const uint32_t lim = zone_secondary_stale_max(cfg, zc, zone_vname(e));
  const bool serving = zone_expired_serves_stale(cfg, zc, zone_vname(e), deadline, now);
  E.expired++;
  if (serving) E.stale++;
  else E.servfail++;
  if (!E.oldest_since || deadline < E.oldest_since) {
    E.oldest_since = deadline;
    snprintf(E.oldest_zone, sizeof(E.oldest_zone), "%s", e->domain);
    snprintf(E.oldest_view, sizeof(E.oldest_view), "%s", zone_vname(e));
  }
  if (x->exp_state == 0) {
    const bool stopped = x->exp_stopped;                /* (it was expired when the restore installed it: `expired while stopped`) */
    x->exp_stopped = false;
    x->exp_state = 1;
    x->exp_since = deadline;
    atomic_store_explicit(&x->last_stale_log_time, now, memory_order_release);
    atomic_fetch_add_explicit(&X.expire_events, 1, memory_order_relaxed);
    if (event_ok(now)) log_expired(e, deadline, atomic_load_explicit(&e->last_successful_transfer, memory_order_acquire), serving, stopped);
  }
  if (lim && cfg && cfg->serve_stale && !serving && x->exp_state != 2) {
    x->exp_state = 2;
    atomic_fetch_add_explicit(&X.stale_capped, 1, memory_order_relaxed);
    if (event_ok(now)) {
      char d[32], l[32];
      fmt_dur(now - deadline, d, sizeof(d));
      fmt_dur(lim, l, sizeof(l));
      kdns_logc(LOGC_GENERAL, LOG_ERR, "[Zone] (zone.expired) secondary-expired: stale-limit zone '%s' view '%s' expired for %s, secondary-stale-max %s reached: answering SERVFAIL (EDE 24) from now on",
                e->domain, zone_vname(e), d, l);
    }
  }
  const time_t last = atomic_load_explicit(&x->last_stale_log_time, memory_order_acquire);
  if (now - last >= (time_t)hourly_s() && E.nhourly < XFR_HOURLY_PICK) {
    E.hourly[E.nhourly] = e;
    E.hourly_serving[E.nhourly] = serving;
    E.hourly_lim[E.nhourly] = serving && lim ? lim : 0;
    E.nhourly++;
  }
}

void xfr_expiry_end(time_t now) {
  atomic_store_explicit(&X.expired_zones, E.expired, memory_order_relaxed);
  atomic_store_explicit(&X.expired_stale, E.stale, memory_order_relaxed);
  atomic_store_explicit(&X.expired_servfail, E.servfail, memory_order_relaxed);
  const bool many = E.expired > XFR_SUMMARY_ABOVE;
  if (many || (E.suppressed > 0 && (!E.summary_at || now - E.summary_at >= (time_t)hourly_s()))) {
    if (E.summary_at && now - E.summary_at < (time_t)hourly_s()) return;
    E.summary_at = now;
    char ts[40], sup[64] = "";
    fmt_utc(E.oldest_since, ts, sizeof(ts));
    if (E.suppressed) snprintf(sup, sizeof(sup), "; %" PRIu64 " event line(s) suppressed", E.suppressed);
    kdns_logc(LOGC_GENERAL, LOG_WARNING, "[Zone] (zone.expired) secondary-expired: summary: %" PRIu64 " zone(s) expired (%" PRIu64 " serving stale, %" PRIu64 " SERVFAIL), oldest '%s' view '%s' since %s%s",
              E.expired, E.stale, E.servfail, E.expired ? E.oldest_zone : "-", E.expired ? E.oldest_view : "-", ts, sup);
    E.suppressed = 0;
    for (unsigned i = 0; i < E.nhourly; i++) {      /* (the summary stands for the hourly lines: their clocks start again) */
      zone_x_t *x = zone_x(E.hourly[i]);
      if (x) atomic_store_explicit(&x->last_stale_log_time, now, memory_order_release);
    }
    return;
  }
  for (unsigned i = 0; i < E.nhourly; i++) {
    zone_db_entry_t *e = E.hourly[i];
    zone_x_t *x = zone_x(e);
    if (!x) continue;
    char d[32], l[48] = "";
    fmt_dur(now - x->exp_since, d, sizeof(d));
    if (E.hourly_lim[i]) {
      char ld[32];
      const int64_t left = (int64_t)E.hourly_lim[i] - (int64_t)(now - x->exp_since);
      fmt_dur(left, ld, sizeof(ld));
      snprintf(l, sizeof(l), ", stale limit in %s", ld);
    }
    kdns_logc(LOGC_GENERAL, LOG_WARNING, "[Zone] (zone.expired) secondary-expired: still-expired zone '%s' view '%s' expired for %s; %s%s", e->domain, zone_vname(e), d,
              E.hourly_serving[i] ? "serving stale data" : "answering SERVFAIL", l);
    atomic_store_explicit(&x->last_stale_log_time, now, memory_order_release);
  }
}
