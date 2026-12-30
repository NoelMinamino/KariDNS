/* dns_repl_pub.c - see dns_repl_pub.h */
#include "dns_repl_pub.h"

#include <errno.h>
#include <openssl/evp.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <syslog.h>
#include <unistd.h>
#include "ctl_kcr.h"
#include "dns_catalog_zone.h"
#include "dns_xfr_state.h"
#include "dns_config_parser.h"
#include "dns_cpu_rest.h"
#include "dns_db_repl.h"
#include "dns_epoch_rcu.h"
#include "dns_long_work.h"
#include "dns_repl_link.h"
#include "dns_server_internal.h"
#include "dns_snapshot_rcu.h"
#include "dns_thread_name.h"
#include "dns_utils.h"
#include "dns_wire.h"
#include "dns_zone_krs.h"
#include "dns_zone_settings.h"

_Static_assert(KARIDNS_FEEDS_MAX == CTL_KCR_FEEDS && KARIDNS_FEED_PEERS_MAX == CTL_KCR_PEERS && KRS_ID_LEN == CTL_KCR_ID, "the configuration, KRS1 and KCR1 have the same limits");

#define WORK_MS (CPU_REST_WORK_US / 1000)  /* the thread works so long, and then rests as long as it worked; while queries come, longer (cpu_rest_times()) */
#define READ_RATE 16777216                 /* octets a second that are read from the zone store for the ids (as its scrub reads): the pages of the queries stay in memory */
#define TAKE_RATE 1048576                  /* octets a second that karidns-ctrl has to take of a zone, beside the REPL_STALL_MS that it can be busy with something else: the version is held meanwhile */
#define WALK_SHARE 9                       /* between two walks over the zones of a database, and between two looks into the box of the names, there is so many times the length of the last one */
#define NEWS_SIZE 65536                    /* names of zones that were published, until the thread looks: about 2,000.  More: news_read() finds out itself what has changed */

/* ---- what other threads leave here ---- */

static struct {
  pthread_mutex_t mu;
  pthread_cond_t cv;
  int in, out;                             /* the pipes of the newest karidns-ctrl that the thread has not taken yet; -1: none */
  uint8_t *news[2];                        /* the publications: the view and the zone, each with its length (1) in front.  One is written, the other one read */
  size_t len;
  int cur;
  bool lost;                               /* there was no room */
} M = { .mu = PTHREAD_MUTEX_INITIALIZER, .cv = PTHREAD_COND_INITIALIZER, .in = -1, .out = -1 };
static bool g_started;                     /* the control thread's (and the start's) */
static const repl_db_ops_t *g_db;          /* NULL: no database */
static _Atomic bool g_reloading;
static _Atomic(const char *) g_trouble;    /* why the thread cannot do its work now; NULL: it can */
static unsigned g_times = 1;               /* cpu_rest_times() */
static long_work_t g_queries;              /* for queries_watch(): whether any come */

/* A version of a zone is in force (zone_publish_ex(), with the writer lock of the zone).  A few octets are copied under a lock that nobody holds for longer than that */
static void published(const char *view, const char *zone) {
  const size_t vn = strlen(view), n = strlen(zone);
  pthread_mutex_lock(&M.mu);
  if (vn > 255 || n > 255 || M.len + 2 + vn + n > NEWS_SIZE) {
    M.lost = true;
  } else {
    uint8_t *const p = M.news[M.cur] + M.len;
    p[0] = (uint8_t)vn;
    memcpy(p + 1, view, vn);               /* (a copy: the name can be that of a job which ends) */
    p[1 + vn] = (uint8_t)n;
    memcpy(p + 2 + vn, zone, n);
    M.len += 2 + vn + n;
  }
  pthread_mutex_unlock(&M.mu);
}

/* ---- versions that were replaced a moment ago, for the differences (KRD1): the last step of a zone, and only for seconds ---- */

#define KEEP_MS 2000                       /* longer than from one look into the box of the names to the next one.  Whoever is not looked at by then is sent whole */
#ifndef KEEP_BYTES                         /* (a unit test has fewer) */
#define KEEP_BYTES 67108864                /* all of them; a larger one only when there is no other */
#endif
typedef struct keep_s {
  struct keep_s *chain, *next, *prev;      /* of the same slot; the one that was kept after it, and before it */
  zone_db_entry_t *e;                      /* held, and the version too: a zone that goes takes its versions with it */
  zone_version_t *v;
  int64_t at;
} keep_t;
static struct {
  pthread_mutex_t mu;                      /* nobody waits for anything while it is held */
  keep_t *slot[1024], *head, *tail;        /* head: the oldest one */
  size_t n, bytes;
  char view[KARIDNS_FEEDS_MAX][KARIDNS_VIEW_NAME_MAX];      /* those with feeds: of the others nothing is kept */
  unsigned nviews;
} K = { .mu = PTHREAD_MUTEX_INITIALIZER };

static keep_t **keep_slot(const zone_db_entry_t *e) { return &K.slot[(e->id * 2654435761u >> 7) & 1023]; }

/* A version has just been replaced, and is not retired yet (zone_published(), with the writer lock of the zone).  The one that the thread has looked at last is the first one that is replaced after it: a later one is not kept
 * beside it.  Nothing is let go here, because that can free the entry whose lock is held */
static void replaced(zone_db_entry_t *e, zone_version_t *v) {
  unsigned vi = 0;
  pthread_mutex_lock(&K.mu);
  while (vi < K.nviews && strcasecmp(K.view[vi], zone_vname(e)) != 0) vi++;
  if (vi == K.nviews) {
    pthread_mutex_unlock(&K.mu);
    return;
  }
  keep_t **const s = keep_slot(e), *k = *s;
  while (k && k->e != e) k = k->chain;
  if (!k && (K.n == 0 || K.bytes + v->bytes <= KEEP_BYTES) && (k = malloc(sizeof(*k))) != NULL) {
    xfr_entry_hold(e);
    atomic_fetch_add_explicit(&v->xfr_refs, 1, memory_order_acq_rel);
    *k = (keep_t){ .chain = *s, .prev = K.tail, .e = e, .v = v, .at = dns_mono_ms() };
    *s = k;
    if (K.tail) K.tail->next = k;
    else K.head = k;
    K.tail = k;
    K.n++;
    K.bytes += v->bytes;
  }
  pthread_mutex_unlock(&K.mu);
}

/* e: the one of this entry; NULL: the oldest one, when it was kept before `before`.  It is the caller's then */
static keep_t *keep_take(const zone_db_entry_t *e, int64_t before) {
  pthread_mutex_lock(&K.mu);
  keep_t *k = e ? *keep_slot(e) : K.head;
  while (e && k && k->e != e) k = k->chain;
  if (k && !e && k->at >= before) k = NULL;
  if (k) {
    keep_t **s = keep_slot(k->e);
    while (*s != k) s = &(*s)->chain;
    *s = k->chain;
    if (k->prev) k->prev->next = k->next;
    else K.head = k->next;
    if (k->next) k->next->prev = k->prev;
    else K.tail = k->prev;
    K.n--;
    K.bytes -= k->v->bytes;
  }
  pthread_mutex_unlock(&K.mu);
  return k;
}

static void keep_drop(keep_t *k) {
  atomic_fetch_sub_explicit(&k->v->xfr_refs, 1, memory_order_acq_rel);
  xfr_entry_release(k->e);
  free(k);
}

static void keep_sweep(int64_t before) {
  for (keep_t *k; (k = keep_take(NULL, before)) != NULL;) keep_drop(k);
}

/* What the thread says of itself (karictl replstatus): it fills this once in a while, and whoever asks copies it */
static struct {
  pthread_mutex_t mu;
  repl_status_t s[KARIDNS_FEEDS_MAX];
  ctl_when_t when[KARIDNS_FEEDS_MAX];      /* the moment of a feed whose zones do not all begin here: the age is made when somebody asks */
  size_t n;
  bool link;                               /* karidns-ctrl is connected */
} Q = { .mu = PTHREAD_MUTEX_INITIALIZER };

size_t repl_pub_status(repl_status_t out[REPL_STATUS_MAX]) {
  _Static_assert((int)KARIDNS_FEEDS_MAX <= (int)REPL_STATUS_MAX, "every feed has its place");
  const int64_t now = dns_mono_ms();
  size_t n = 0;
  rcu_aux_read_lock();
  const server_config_t *const cfg = acquire_config_snapshot();
  pthread_mutex_lock(&Q.mu);
  /* the configuration says which feeds there are: the thread may not have come to a new one yet, and it does nothing at all as long as there is no karidns-ctrl */
  for (const view_config_t *v = cfg ? cfg->views : NULL; v; v = v->next) {
    for (const publish_feed_t *f = v->feeds; f && n < REPL_STATUS_MAX; f = f->next, n++) {
      size_t i = 0;
      while (i < Q.n && !(strcmp(Q.s[i].feed, f->name) == 0 && strcasecmp(Q.s[i].view, v->name) == 0)) i++;
      if (i < Q.n) {
        out[n] = Q.s[i];
        if (out[n].age) out[n].age = ctl_age(now, Q.when[i]);
        if (out[n].age == 0 && Q.s[i].age) out[n].age = 1;      /* (0: they begin here) */
        continue;
      }
      memset(&out[n], 0, sizeof(out[n]));
      snprintf(out[n].view, sizeof(out[n].view), "%s", v->name);
      snprintf(out[n].feed, sizeof(out[n].feed), "%s", f->name);
      snprintf(out[n].why, sizeof(out[n].why), "%s", Q.link ? "its zones are being listed" : "karidns-ctrl is not connected");
      out[n].state = REPL_ST_NO_LIST;
      out[n].relay = f->replicated != NULL;
      out[n].age = CTL_AGE_NONE;
    }
  }
  pthread_mutex_unlock(&Q.mu);
  rcu_aux_read_unlock();
  return n;
}

static void ends_close(int in, int out) {
  if (in >= 0) close(in);
  if (out >= 0) close(out);
}

void repl_pub_feed(int in, int out) {
  pthread_mutex_lock(&M.mu);
  const int old_in = M.in, old_out = M.out;
  M.in = in;
  M.out = out;
  pthread_cond_signal(&M.cv);
  pthread_mutex_unlock(&M.mu);
  ends_close(old_in, old_out);
}

void repl_pub_reload(bool on) { atomic_store_explicit(&g_reloading, on, memory_order_release); }

void repl_pub_db(const repl_db_ops_t *ops) { g_db = ops; }

void repl_pub_prepare(void) {
  uint8_t d[EVP_MAX_MD_SIZE];
  unsigned n;
  (void)EVP_Digest("", 0, d, &n, EVP_sha384(), NULL);      /* (when it does not work, the zones have no id, and that is said then) */
  g_times = cpu_rest_times();
  queries_watch(&g_queries);
}

/* ---- the table: the zones of the feeds.  Of the thread, as everything below ---- */

#define FEED_FRAME (CTL_KCR_HDR + 12 + CTL_NAME_LEN * (1 + CTL_KCR_PEERS))

typedef struct {
  char *name;                              /* absolute, lower case */
  uint32_t walk;                           /* of the database: the walk that has seen it last (pub_view_t.walk); 0: none since it was gone */
  uint8_t view;                            /* in T.view */
  bool due : 1;                            /* in T.due */
  bool conf : 1;                           /* a zone { } of the configuration; else one of the database */
  bool query : 1;                          /* it has an allow-query of its own, which does not go with it (one of the database cannot have any) */
  bool sec : 1;                            /* a secondary zone: with conf one of the configuration or a member of a catalog zone, else one of the database */
  bool expired : 1;                        /* ... whose time was over when it was looked at */
  bool old : 1;                            /* ... that is older than its feeds: they say since when (docs/kdctl1-spec.md 13.5, "The age") */
  uint16_t feeds;                          /* the feeds that have it, a bit for each; 0: it has left them */
  uint16_t off;                            /* those of them that have no secondary zones, and have it only because it hides a primary one of the database: for them it is unavailable */
  uint16_t known, said;                    /* those that were told of it, and of these those that have its present state */
  uint16_t old_in, old_said;               /* the feeds where karidns-ctrl has it as old, and of these those that have the present moment */
  ctl_when_t when;                         /* of a secondary zone.  old: when the server where it begins was last known to have this version; else when it was last seen here to be the present one */
  uint64_t order, set;                     /* the state that was looked at last: the number of its publication, or its key in the database, and a hash of its settings (set 0: unavailable) */
} pub_zone_t;

typedef struct {
  char name[CTL_NAME_LEN];
  uint64_t def, peers;                     /* what decides which zones it has: another one is another feed, whatever its name; a hash of its peers */
  uint8_t view;
  char relay[CTL_NAME_LEN];                /* the feed of another server that this one gives on (G[] has its zones); empty: it is no relay */
  bool secs;                               /* it has every secondary zone of the view too */
  bool aged;                               /* karidns-ctrl was told another age than 0: not all of its zones begin here ... */
  ctl_when_t age;                          /* ... this moment (CTL_WHEN_NEVER: there is no list) */
  int64_t age_at;                          /* ... and looked at last then */
  time_t whole;                            /* the last COMPLETE, by the clock of the wall; 0: none */
  size_t names_at;                         /* with this T.changes its names were looked for: ... */
  bool sec, lost;                          /* ... some are secondary zones; some are nowhere */
  bool owed;                               /* something was said of it since its last COMPLETE, or it had none, or it has other peers: a new one waits for it */
  bool told;                               /* in the log: that it had a whole set ... */
  uint64_t said;                           /* ... and a hash of the reason why it has none for long.  0: it is not in the log, or it is over */
  int64_t since;                           /* it has no whole set since then, or since that was said */
  size_t lack;                             /* before its first whole set: the zones of the database whose data has not come, and since when there are so many */
  int64_t lack_since;
  char **zones;                            /* as in publish_feed_t: one block of memory */
  int nzones;
} pub_feed_t;

typedef struct {
  char name[KARIDNS_VIEW_NAME_MAX];
  uint64_t token;                          /* repl_set_state() before the first zone was looked at; 0: there was no whole set then */
  bool db;                                 /* it has zones of the database: they come by walks */
  bool walked;                             /* the walk with this token has come to its end */
  bool again;                              /* names of publications were lost: another walk.  The set is as whole as it was: what makes a change one is the token */
  uint32_t walk;                           /* the number of the last one, never 0 */
  int64_t next;                            /* the next one not before then */
  char **cat;                              /* the catalog zones of the view: ncat1 of the configuration, behind them those of the database that the last walk has seen */
  size_t ncat, ncat1;
} pub_view_t;

typedef struct {
  uint64_t gen;                            /* of the configuration it was made from; 0: there is none */
  uint64_t rebuilt;                        /* the snapshots that were built, when the zones of the database were looked at: a member of a catalog can hide one, or hide it no more */
  uint64_t names;                          /* ... and before the names of the members of catalogs were read */
  pub_view_t view[KARIDNS_FEEDS_MAX];
  unsigned nviews, nfeeds;
  pub_feed_t feed[KARIDNS_FEEDS_MAX];
  pub_zone_t *zone;
  uint8_t *said;                           /* the FEED frames of karidns-ctrl, and FEEDS behind them */
  size_t nsaid;
  uint32_t *slot, *due;                    /* slot: open addressing, index + 1; due: a ring of cap + 1 places.  First come, first served: whatever is looked at again and again, each has its turn */
  size_t changes;                          /* of the names, or of what kind of zone one is */
  size_t n, cap, mask, ndue, due0;         /* due0: the place of the first one */
  size_t must;                             /* so many of the first ones have to be looked at before a set is whole: those that a walk or a new table has found.  What is published later comes with a later
                                            * set, or a zone that changes all the time would keep every set from being whole */
} pub_table_t;

static pub_table_t T;

/* The walk that is under way */
static struct {
  bool on, bad;                            /* bad: it says nothing about the zones that it did not see */
  unsigned vi;
  repl_db_cursor_t cur;
  int64_t t0;
  uint64_t *loc;                           /* by the place in T.zone: where the zone is in the store (NULL: no memory, and the zones are read in any order) */
  size_t nloc;
  char **cat;                              /* the catalog zones that the database has this server take */
  size_t ncat;
} W;

static struct {
  int in, out;                             /* -1: no connection */
  bool over, greeted, fresh;               /* fresh: nothing was said on it yet */
  uint8_t ib[CTL_KCR_WANT_MAX * 2];
  size_t ilen;
  bool want, cancel;                       /* a WANT that has no END yet */
  uint64_t token;
  uint16_t feed;
  uint8_t zone[CTL_KCR_NAME_MAX], has[KRS_ID_LEN];      /* has: the version of the peer, or zeros */
  uint16_t zone_len;
  bool serving;                            /* a zone is written: ... */
  uint64_t sent;                           /* ... so many octets of it ... */
  int64_t slow;                            /* ... and how long karidns-ctrl was waited for meanwhile */
} L = { .in = -1, .out = -1 };

static int64_t g_worked;                   /* the thread works since then, without the time that it has waited */
static int64_t g_read_us;                  /* what was read from the store since the last rest takes so long at READ_RATE */

static char lower(char c) { return c >= 'A' && c <= 'Z' ? (char)(c | 0x20) : c; }

static uint32_t name_hash(unsigned view, const char *s) {
  uint32_t h = 2166136261u ^ view;
  for (; *s; s++) h = (h ^ (uint8_t)*s) * 16777619u;
  return h ^ (h >> 15);
}

/* the slot of the zone, or the free one where it belongs */
static uint32_t *slot_of(const pub_table_t *t, unsigned view, const char *name) {
  size_t i = name_hash(view, name) & t->mask;
  while (t->slot[i] && (t->zone[t->slot[i] - 1].view != view || strcmp(t->zone[t->slot[i] - 1].name, name) != 0)) i = (i + 1) & t->mask;
  return &t->slot[i];
}

static pub_zone_t *table_find(const pub_table_t *t, unsigned view, const char *name) {
  if (!t->slot) return NULL;
  const uint32_t *const s = slot_of(t, view, name);
  return *s ? &t->zone[*s - 1] : NULL;
}

static void names_free(char **name, size_t n) {
  for (size_t i = 0; i < n; i++) free(name[i]);
  free(name);
}

static bool names_add(char ***name, size_t *n, const char *s) {
  char *const c = strdup(s), **const a = c ? realloc(*name, (*n + 1) * sizeof(*a)) : NULL;      /* (a server has a few catalog zones) */
  if (a) *name = a, a[(*n)++] = c;
  else free(c);
  return a != NULL;
}

static void table_free(pub_table_t *t) {
  for (unsigned i = 0; i < t->nviews; i++) names_free(t->view[i].cat, t->view[i].ncat);
  for (size_t i = 0; i < t->n; i++) free(t->zone[i].name);
  for (unsigned i = 0; i < t->nfeeds; i++) free(t->feed[i].zones);
  free(t->zone);
  free(t->slot);
  free(t->due);
  free(t->said);
  memset(t, 0, sizeof(*t));
}

static bool table_room(pub_table_t *t, size_t cap) {
  size_t slots = 16;
  while (slots < cap * 2) slots *= 2;
  t->cap = cap;
  t->mask = slots - 1;
  t->zone = calloc(cap + 1, sizeof(*t->zone));
  t->due = calloc(cap + 1, sizeof(*t->due));
  t->slot = calloc(slots, sizeof(*t->slot));
  return t->zone && t->due && t->slot;
}

/* Room for another zone: twice as much as there are, without those that have left the feeds.  Every pointer to a zone is another one afterwards */
static bool table_grow(pub_table_t *t) {
  pub_table_t g = *t;
  size_t live = 0;
  if (t->n < t->cap) return true;
  for (size_t i = 0; i < t->n; i++) live += t->zone[i].feeds != 0;
  if (!table_room(&g, live * 2 + 64)) {
    free(g.zone);
    free(g.due);
    free(g.slot);
    return false;
  }
  g.n = g.ndue = g.due0 = g.must = 0;
  for (size_t i = 0; i < t->n; i++) {
    pub_zone_t *const z = &t->zone[i];
    if (!z->feeds) {
      free(z->name);
      continue;
    }
    if (W.loc && i < W.nloc) W.loc[g.n] = W.loc[i];
    g.zone[g.n] = *z;
    *slot_of(&g, z->view, z->name) = (uint32_t)++g.n;
  }
  for (size_t i = 0; i < t->ndue; i++) {   /* in their order; their names are still there, but for those that have left */
    const pub_zone_t *const z = &t->zone[t->due[(t->due0 + i) % (t->cap + 1)]];
    if (!z->feeds) continue;
    g.due[g.ndue++] = *slot_of(&g, z->view, z->name) - 1;
    g.must += i < t->must;
  }
  free(t->zone);
  free(t->due);
  free(t->slot);
  *t = g;
  return true;
}

static pub_zone_t *table_add(pub_table_t *t, unsigned vi, const char *name, uint16_t feeds) {
  char *const n = table_grow(t) ? strdup(name) : NULL;
  if (!n) return NULL;
  pub_zone_t *const z = &t->zone[t->n];
  *z = (pub_zone_t){ .name = n, .view = (uint8_t)vi, .feeds = feeds };
  *slot_of(t, vi, n) = (uint32_t)++t->n;
  t->changes++;
  return z;
}

static void look_later(pub_zone_t *z) {
  if (z->due) return;
  z->due = true;
  T.due[(T.due0 + T.ndue++) % (T.cap + 1)] = (uint32_t)(z - T.zone);
}

static pub_zone_t *look_next(void) {
  pub_zone_t *const z = &T.zone[T.due[T.due0]];
  T.due0 = (T.due0 + 1) % (T.cap + 1);
  T.ndue--;
  T.must -= T.must != 0;
  z->due = false;
  return z;
}

static int name_cmp(const void *a, const void *b) { return strcmp(a, *(char *const *)b); }

static int view_index(const pub_table_t *t, const char *name) {
  for (unsigned i = 0; i < t->nviews; i++) if (strcasecmp(t->view[i].name, name) == 0) return (int)i;
  return -1;
}

/* the feeds of the view that have a zone of this name, when there is one; sec: a secondary one.  Those that name their zones make no difference between the two */
static uint16_t feeds_with(const pub_table_t *t, unsigned vi, const char *name, bool sec) {
  uint16_t feeds = 0;
  for (unsigned i = 0; i < t->nfeeds; i++)
    if (t->feed[i].view == vi && !t->feed[i].relay[0] && (!t->feed[i].zones ? !sec || t->feed[i].secs : NULL != bsearch(name, t->feed[i].zones, (size_t)t->feed[i].nzones, sizeof(char *), name_cmp))) feeds |= (uint16_t)(1u << i);
  return feeds;
}

/* A zone of the configuration, or a member of a catalog zone (a zone { } of the same name comes first).  false: no memory */
static bool table_conf(pub_table_t *t, unsigned vi, const char *domain, bool sec, bool catalog) {
  char name[DNS_NAME_TEXT_SIZE];
  size_t k = 0;
  if (strlen(domain) >= sizeof(name)) return true;
  for (; domain[k]; k++) name[k] = lower(domain[k]);
  name[k] = '\0';
  if (catalog && !names_add(&t->view[vi].cat, &t->view[vi].ncat, name)) return false;
  const uint16_t feeds = feeds_with(t, vi, name, sec);
  if (!feeds || table_find(t, vi, name)) return true;
  pub_zone_t *const z = table_add(t, vi, name, feeds);
  if (z) z->conf = true, z->sec = sec;
  return z != NULL;
}

static bool is_member(const zdir_elem_t *el) {
  const zone_db_entry_t *const e = zdir_entry(el);
  return e && e->source == ZONE_SRC_CATALOG && view_owns_elem(el);
}

/* The zones of a view that its feeds have, from the configuration: one whose file is missing or broken, or that nobody has sent yet, is in the table like any other, and will be unavailable.
 * vs: the members of its catalog zones are there */
static bool table_view(pub_table_t *t, const view_config_t *v, const view_snapshot_t *vs, unsigned vi) {
  size_t n = 0;
  for (const zone_config_t *c = v->zones; c; c = c->next) {
    if (!c->type || !c->domain) continue;
    const bool sec = strcmp(c->type, "slave") == 0;
    if ((sec || strcmp(c->type, "master") == 0) && !table_conf(t, vi, c->domain, sec, c->is_catalog)) return false;
  }
  t->view[vi].ncat1 = t->view[vi].ncat;
  zdir_elem_t *const *const el = vs ? zdir_tick_list(vs, &n) : NULL;
  for (size_t i = 0; i < n; i++) if (is_member(el[i]) && !table_conf(t, vi, el[i]->name, true, false)) return false;
  return true;
}

#define HASH_START 14695981039346656037ULL
static uint64_t hash_more(uint64_t h, const void *p, size_t n) {
  for (const uint8_t *b = p; n--; b++) h = (h ^ *b) * 1099511628211ULL;
  return h;
}
static uint64_t hash_text(uint64_t h, const char *s) { return hash_more(h, s ? s : "", s ? strlen(s) + 1 : 1); }

/* The definition of a feed: the view, the names, and the database that the view takes zones from (as view_identity() in dns_db_store.c has it).  What the zones are at the moment is no part of it:
 * a zone that leaves the view leaves the feed, which goes on */
static uint64_t feed_def(const server_config_t *cfg, const view_config_t *v, const publish_feed_t *f) {
  const database_config_t *const db = &cfg->database;
  uint64_t h = hash_text(HASH_START, v->name);
  if (db->enabled && !v->database_none) {
    h = hash_text(h, db->driver);
    h = hash_text(h, v->database_file ? v->database_file : db->database_file);
    h = hash_text(h, v->database_schema ? v->database_schema : db->schema);
    h = hash_text(h, db->conninfo_file);
  }
  h = hash_text(h, f->replicated ? "replicated" : f->zones ? "these" : f->secondaries ? "all, and secondaries" : "all");
  if (f->replicated) h = hash_text(h, f->replicated);
  for (int i = 0; f->zones && i < f->nzones; i++) h = hash_text(h, f->zones[i]);
  return h;
}

/* the names of a feed, in one block */
static bool feed_zones(pub_feed_t *p, const publish_feed_t *f) {
  size_t n = (size_t)f->nzones * sizeof(char *);
  if (!f->zones) return true;
  for (int i = 0; i < f->nzones; i++) n += strlen(f->zones[i]) + 1;
  if (!(p->zones = malloc(n))) return false;
  char *s = (char *)(p->zones + f->nzones);
  for (int i = 0; i < f->nzones; i++) {
    const size_t l = strlen(f->zones[i]) + 1;
    p->zones[i] = memcpy(s, f->zones[i], l);
    s += l;
  }
  p->nzones = f->nzones;
  return true;
}

/* The table of the configuration that is in force; within a read section.  false: no memory */
static bool table_make(pub_table_t *t, const server_config_t *cfg) {
  size_t cap = 0;
  unsigned secs = 0;
  memset(t, 0, sizeof(*t));
  t->gen = cfg->generation;
  t->names = t->rebuilt = atomic_load_explicit(&g_zone_db_rebuild_gen, memory_order_seq_cst);
  zone_db_snapshot_t *const snap = acquire_zone_snapshot();      /* (after the number) */
  for (const view_config_t *v = cfg->views; v; v = v->next) {
    for (const zone_config_t *c = v->feeds ? v->zones : NULL; c; c = c->next) cap++;
    for (const publish_feed_t *f = v->feeds; f; f = f->next) secs |= (f->secondaries || f->zones ? ZONE_SAY_SECONDARIES : 0) | (f->replicated ? ZONE_SAY_REPLICAS : 0);
    const view_snapshot_t *const vs = v->feeds ? snapshot_find_view(snap, v->name) : NULL;
    size_t n = 0;
    if (vs) (void)zdir_tick_list(vs, &n);
    cap += n;
  }
  atomic_store_explicit(&g_published_secondaries, secs, memory_order_seq_cst);      /* (each of them is looked at after this) */
  pthread_mutex_lock(&K.mu);
  K.nviews = 0;
  for (const view_config_t *v = cfg->views; v; v = v->next) if (v->feeds && K.nviews < KARIDNS_FEEDS_MAX) snprintf(K.view[K.nviews++], sizeof(K.view[0]), "%s", v->name);
  pthread_mutex_unlock(&K.mu);
  if (!table_room(t, cap) || !(t->said = malloc(KARIDNS_FEEDS_MAX * FEED_FRAME + FEED_FRAME))) return false;
  for (const view_config_t *v = cfg->views; v; v = v->next) {
    if (!v->feeds) continue;
    const unsigned vi = t->nviews++;
    pub_view_t *const w = &t->view[vi];
    snprintf(w->name, sizeof(w->name), "%s", v->name);
    w->db = g_db && cfg->database.enabled && !v->database_none;
    if (!w->db) w->token = cfg->generation;      /* (as repl_set_state(): it is made only while no reload runs, step()) */
    for (const publish_feed_t *f = v->feeds; f; f = f->next) {
      const uint64_t def = feed_def(cfg, v, f);
      t->nsaid += ctl_kcr_put_feed(t->said + t->nsaid, (uint16_t)t->nfeeds, def, f->name, f->peers, (unsigned)f->npeers);
      pub_feed_t *const p = &t->feed[t->nfeeds++];
      snprintf(p->name, sizeof(p->name), "%s", f->name);
      p->def = def;
      p->peers = HASH_START;
      for (int i = 0; i < f->npeers; i++) p->peers = hash_text(p->peers, f->peers[i]);
      p->view = (uint8_t)vi;
      if (f->replicated) snprintf(p->relay, sizeof(p->relay), "%s", f->replicated);
      p->secs = f->secondaries;
      p->owed = true;
      p->names_at = (size_t)-1;
      for (unsigned i = 0; i < T.nfeeds; i++) {      /* what the log has heard of it stays */
        if (strcmp(T.feed[i].name, p->name) != 0 || T.feed[i].def != def) continue;
        p->told = T.feed[i].told;
        p->whole = T.feed[i].whole;
        p->said = T.feed[i].said;
        p->since = T.feed[i].since;
      }
      if (!feed_zones(p, f)) return false;
    }
    if (!table_view(t, v, snapshot_find_view(snap, v->name), vi)) return false;
  }
  t->nsaid += ctl_kcr_put_feeds(t->said + t->nsaid, (uint16_t)t->nfeeds);
  return true;
}

/* ---- the connection ---- */

static void link_over(const char *why) {
  if (L.over) return;
  L.over = true;
  if (why) syslog(LOG_ERR, "[CTRL] (ctrl.link.broken) karidns-ctrl %s: its connection for the zones of the feeds ends, and it is started again.  DNS and karictl are not affected", why);
}

static void link_close(void) {
  ends_close(L.in, L.out);
  memset(&L, 0, sizeof(L));
  L.in = L.out = -1;
}

/* a newer karidns-ctrl is there: what is under way for the old one ends */
static bool link_new(void) {
  pthread_mutex_lock(&M.mu);
  const bool n = M.in >= 0;
  pthread_mutex_unlock(&M.mu);
  return n;
}

static void link_frame(const ctl_kcr_t *f) {
  switch (f->type) {
    case CTL_KCR_HELLO:
      if (f->version != CTL_KCR_VERSION) link_over("speaks another version of KCR1");
      L.greeted = true;
      break;
    case CTL_KCR_WANT:
      if (L.want) return link_over("wants a zone while it gets another one");
      L.want = true;
      L.cancel = false;
      L.token = f->token;
      L.feed = f->feed;
      L.zone_len = f->zone_len;
      memcpy(L.zone, f->zone, f->zone_len);
      memcpy(L.has, f->has, KRS_ID_LEN);
      break;
    default:                               /* CANCEL */
      if (L.want && f->token == L.token) L.cancel = true;
      break;
  }
}

/* What karidns-ctrl has sent; there is something, or the pipe has ended */
static void link_read(void) {
  const ssize_t n = read(L.in, L.ib + L.ilen, sizeof(L.ib) - L.ilen);      /* (there is always room: a whole frame does not stay) */
  if (n < 0 && (errno == EAGAIN || errno == EINTR)) return;
  if (n <= 0) return link_over(NULL);      /* it has ended, and the manager says so */
  size_t used = 0;
  L.ilen += (size_t)n;
  while (!L.over) {
    ctl_kcr_t f;
    const int k = ctl_kcr_next(L.ib + used, L.ilen - used, CTL_KCR_DAEMON, !L.greeted, &f);
    if (k < 0) return link_over("has sent what is no request for a zone");
    if (k == 0) break;
    link_frame(&f);
    used += (size_t)k;
  }
  memmove(L.ib, L.ib + used, L.ilen - used);
  L.ilen -= used;
}

/* Waits for karidns-ctrl; out: also until it takes something again.  How long that was */
static int64_t link_wait(int ms, bool out) {
  struct pollfd p[2] = { { .fd = L.in, .events = POLLIN }, { .fd = L.out, .events = POLLOUT } };
  if (L.over) return 0;
  const int64_t t0 = dns_mono_ms();
  const int n = poll(p, out ? 2 : 1, ms);
  const int64_t waited = dns_mono_ms() - t0;
  g_worked += waited;
  keep_sweep(t0 + waited - KEEP_MS);
  if (n > 0 && p[0].revents) link_read();
  if (link_new()) link_over(NULL);
  return waited;
}

/* At most half of a CPU, less when queries need it, and no more from the store than READ_RATE.  To its end, whatever karidns-ctrl says meanwhile: it could speak all the time */
static void rest(void) {
  int64_t ms = dns_mono_ms() - g_worked;
  if (ms >= WORK_MS && g_queries.give_way && g_queries.give_way(&g_queries)) ms *= g_times;
  if (ms < g_read_us / 1000) ms = g_read_us / 1000;
  if (ms < WORK_MS) return;
  const int64_t until = dns_mono_ms() + (ms > 1000 ? 1000 : ms);
  g_read_us = ms > 1000 && g_read_us > 1000000 ? g_read_us - 1000000 : 0;
  link_wait(ms > 1000 ? 1000 : (int)ms, false);
  const int64_t left = until - dns_mono_ms();
  if (left > 0 && !L.over) usleep((useconds_t)left * 1000);
  g_worked = dns_mono_ms();
}

/* All of it.  false: the connection is over */
static bool put(const uint8_t *p, size_t n) {
  int64_t waited = 0;
  while (n && !L.over) {
    const ssize_t k = write(L.out, p, n);
    if (k > 0) {
      p += k;
      n -= (size_t)k;
      L.sent += (size_t)k;
    } else if (k < 0 && errno == EAGAIN) {
      const int64_t all = REPL_STALL_MS + (int64_t)(L.sent * 1000 / TAKE_RATE) - L.slow, left = REPL_STALL_MS - waited;
      if (left <= 0) {
        link_over("has taken nothing of a zone for 30 s");
      } else if (L.serving && all <= 0) {
        link_over("takes less than 1 MiB of a zone in a second");
      } else {
        const int64_t ms = link_wait(left > 1000 ? 1000 : (int)left, true);
        waited += ms;
        L.slow += ms;
        if (dns_mono_ms() - g_worked >= WORK_MS) rest();      /* (it can speak and not listen) */
      }
    } else if (k == 0 || errno != EINTR) {
      link_over(NULL);
    }
  }
  return !L.over;
}

/* ---- a version of a zone ---- */

typedef struct {
  zone_db_entry_t *entry;                  /* held: a reload that removes the zone frees the entry, and with it the version that it serves */
  zone_version_t *ver;                     /* pinned: a newer one replaces it */
  repl_db_body_t body;                     /* the same for a zone of the database */
  const zone_image_t *img;                 /* NULL: only order and set are known */
  uint32_t serial;
  uint64_t order, set;
  bool query, expired, old;                /* as in pub_zone_t */
  ctl_when_t when;
  zone_ext_shared_t *sh;                   /* of a zone of a relay: the settings that came with it, which o points into */
  krs_image_opts_t o;
} pin_t;
typedef enum { PIN_OK, PIN_NONE, PIN_LATER } pin_rc_t;      /* PIN_NONE: it is unavailable; PIN_LATER: a reload is under way */

/* The tag definitions of the configuration: a copy, because the configuration can go while a zone is read.  The same ones for most zones, so the last copy stays */
static struct {
  uint64_t gen;
  const ecs_tag_def_t *from;
  ecs_tag_def_t *def;
  int n;
  uint64_t hash;
} g_tags[2];

static bool tags_take(int k, uint64_t gen, const ecs_tag_def_t *from, int n) {
  if (g_tags[k].gen == gen && g_tags[k].from == from && g_tags[k].n == n) return true;
  free_ecs_tags_array(g_tags[k].def, g_tags[k].n);
  memset(&g_tags[k], 0, sizeof(g_tags[k]));
  if (n > 0 && !(g_tags[k].def = clone_ecs_tags_array(from, n))) return false;
  uint64_t h = HASH_START;
  for (int i = 0; i < n; i++) {
    h = hash_more(h, from[i].tag, strlen(from[i].tag) + 1);
    for (int c = 0; c < from[i].cidr_count; c++) h = hash_more(h, from[i].cidrs[c].cidr, strlen(from[i].cidrs[c].cidr) + 1);
    h = hash_more(h, "", 1);
  }
  g_tags[k].gen = gen;
  g_tags[k].from = from;
  g_tags[k].n = n;
  g_tags[k].hash = h;
  return true;
}

/* Its settings, as karicheck zone --content-id has them (tools/admin/karicheck.c kc_content_id()).  z: its configuration, NULL: it has none of its own; img: NULL, or data that can bring trusted
 * resolvers.  PIN_NONE: they do not fit */
static pin_rc_t settings_take(pin_t *p, server_config_t *cfg, const zone_config_t *z, const char *view, const zone_image_t *img) {
  static char text[KARIDNS_SETTINGS_MAX + 1], canon[KARIDNS_SETTINGS_MAX + 1];
  char err[200];
  int nt = 0;
  const zone_ext_t *const x = z ? zext(z) : NULL;
  const acl_entry_t *const trusted = img ? zone_image_ecs_trusted(img, &nt) : NULL;
  size_t n = zone_settings_render_in_view(cfg, z, view, false, text, sizeof(text));
  if (n != (size_t)-1) n = zone_settings_canonical(text, n, trusted, nt, canon, sizeof(canon), err, sizeof(err));
  if (n == (size_t)-1) return PIN_NONE;
  const bool own[2] = { x && x->location_tags, x && x->ecs_tags };
  if (!tags_take(0, cfg->generation, own[0] ? x->location_tags : cfg->location_tags, own[0] ? x->location_tag_count : cfg->location_tag_count) ||
      !tags_take(1, cfg->generation, own[1] ? x->ecs_tags : cfg->ecs_tags, own[1] ? x->ecs_tag_count : cfg->ecs_tag_count)) {
    atomic_store_explicit(&g_trouble, "out of memory", memory_order_release);
    return PIN_LATER;
  }
  p->o.settings = canon;
  p->o.settings_len = n;
  uint64_t h = hash_more(HASH_START, canon, n);
  for (int k = 0; k < 2; k++) {
    p->o.conf_tags[k] = g_tags[k].def;
    p->o.conf_tag_count[k] = g_tags[k].n;
    h = hash_more(h, &g_tags[k].hash, sizeof(g_tags[k].hash));
  }
  p->set = h | 1;
  return PIN_OK;
}

static bool img_set(pin_t *p, const zone_image_t *img) {
  const uint32_t soa = img && img->n_rrs > 0 ? zone_image_apex_soa(img) : ZONE_IMAGE_NONE;
  if (soa == ZONE_IMAGE_NONE || zone_image_rr_rdlen(img, soa) < 20) return false;
  p->serial = ctl_get32(zone_image_rr_rdata(img, soa) + zone_image_rr_rdlen(img, soa) - 20);      /* (the last five fields have 4 octets each) */
  p->img = img;
  return true;
}

/* A zone of the database: what its version is.  Its data comes with pin_data(), because it may have to be read */
static pin_rc_t pin_db(const pub_zone_t *z, pin_t *p) {
  zone_ext_shared_t *sh;
  const char *const view = T.view[z->view].name;
  const int r = g_db->one(view, z->name, &p->order, &sh);
  zone_config_t *const own = r == 1 ? db_zone_config_new(z->name, sh) : NULL;      /* without settings too: the lists of the configuration are not for a zone of the database, and nobody may transfer it */
  rcu_aux_read_lock();
  server_config_t *const cfg = acquire_config_snapshot();
  zone_db_snapshot_t *const snap = acquire_zone_snapshot();
  pin_rc_t rc = cfg && snap && cfg->generation == T.gen && snap->built_gen == T.gen && (own || r != 1) ? PIN_NONE : PIN_LATER;
  const zone_db_entry_t *const e = rc == PIN_NONE ? snapshot_get_zone_in_view(snap, view, z->name) : NULL;
  const bool hidden = e && (e->source != ZONE_SRC_DB || e->is_secondary);      /* (by a member of a catalog: the database has the zone all the same, so it is not gone) */
  if (rc == PIN_NONE && r == 1 && !hidden) rc = settings_take(p, cfg, own, view, NULL);
  rcu_aux_read_unlock();
  if (own) free_zone_config(own);
  if (sh) zone_ext_shared_unref(sh);
  if (rc != PIN_OK) p->set = 0;
  if (hidden) p->order = DBREG_FEED_NEVER;
  return rc;
}

#ifndef UNSEEN_MS
#define UNSEEN_MS 30000                    /* so long a secondary zone that cannot be looked at holds up the age of its feeds (age_unseen()) */
#endif
#define LATE_MS 60000                      /* a refresh that is so much over its time has failed, whatever hinders it */

/* Is this secondary zone older than a feed says of all its zones, and since when?  A refresh that succeeds proves nothing by itself: in a circle of secondary zones they succeed for ever.  What it said
 * counts, zone_confirmed() */
static bool zone_old(const zone_db_entry_t *e, int64_t now, ctl_when_t *when) {
  const zone_x_t *const x = zone_xr(e);
  const int64_t ok = atomic_load_explicit(&x->xfr_ok_ms, memory_order_acquire);
  *when = zone_confirmed(e, now, time(NULL));
  return !ok || ctl_when_after(ok, *when, 999) || atomic_load_explicit(&x->xfr_failed, memory_order_acquire) ||
         now - ok > (int64_t)atomic_load_explicit(&e->refresh, memory_order_relaxed) * 1000 + LATE_MS;
}

/* The version of the zone that is served now.  PIN_OK: pin_drop() has to follow, and until then everything in p stays; the next pin_take() writes over it */
static pin_rc_t pin_take(const pub_zone_t *z, pin_t *p) {
  const char *const view = T.view[z->view].name;
  memset(p, 0, sizeof(*p));
  p->o.apex = z->name;
  if (!z->conf && !z->sec) return pin_db(z, p);
  zone_db_entry_t *const own = z->conf ? NULL : g_db->secondary(view, z->name);      /* (held) */
  rcu_aux_read_lock();
  server_config_t *const cfg = acquire_config_snapshot();
  zone_db_snapshot_t *const snap = acquire_zone_snapshot();
  pin_rc_t rc = cfg && snap && cfg->generation == T.gen && snap->built_gen == T.gen ? PIN_NONE : PIN_LATER;
  zone_db_entry_t *e = rc != PIN_NONE ? NULL : z->conf ? snapshot_get_zone_in_view(snap, view, z->name) : own;
  /* (the next version of a secondary zone is being installed: its settings and its times are there before its data, and are taken back when that is refused) */
  if (e && z->sec && pthread_mutex_trylock(&e->writer_lock) != 0) rc = PIN_LATER, e = NULL;
  if (e && (z->sec ? e->is_secondary && e->source != ZONE_SRC_REPLICA : e->kind == ZONE_KIND_PRIMARY)) {
    const zone_config_t *const set = zone_entry_config(cfg, e);      /* (of a secondary zone with those that its primary has sent, as the transfers of this server have them) */
    p->query = set && zext(set)->acl.query;
    p->expired = z->sec && zone_expiry_state(cfg, e) == ZX_EXPIRED;
    p->old = z->sec && zone_old(e, dns_mono_ms(), &p->when);
    p->order = atomic_load_explicit(&e->publish_order, memory_order_seq_cst);      /* (before the version: a publication between the two is seen again by its notice) */
    zone_version_t *const v = zone_version_for(e, cfg);
    if (v && !p->expired && img_set(p, v->image)) rc = settings_take(p, cfg, set, zone_vname(e), v->image);
    if (rc == PIN_OK) {
      xfr_entry_hold(e);
      atomic_fetch_add_explicit(&v->xfr_refs, 1, memory_order_acq_rel);
      p->entry = e;
      p->ver = v;
    }
  }
  if (e && z->sec) pthread_mutex_unlock(&e->writer_lock);
  rcu_aux_read_unlock();
  if (own) xfr_entry_release(own);
  return rc;
}

/* After PIN_OK: p->img.  PIN_NONE: there is no data that can be used, PIN_LATER: not now */
static pin_rc_t pin_data(const pub_zone_t *z, pin_t *p) {
  if (p->img) return PIN_OK;
  const int r = g_db->body(T.view[z->view].name, z->name, &p->body);
  if (r < 0) return PIN_LATER;
  if (r != 1 || !img_set(p, p->body.img)) return PIN_NONE;
  /* the settings of a new version are in force before its data (and are taken back when that is refused): both are of one version only when the settings are the same before and after */
  pin_t again;
  memset(&again, 0, sizeof(again));
  again.o.apex = z->name;
  return pin_db(z, &again) == PIN_OK && again.set == p->set && again.order == p->order ? PIN_OK : PIN_LATER;
}

static void pin_drop(pin_t *p) {
  if (p->sh) zone_ext_shared_unref(p->sh);
  p->sh = NULL;
  if (p->body.img) g_db->drop(&p->body);
  if (!p->entry) return;
  atomic_fetch_sub_explicit(&p->ver->xfr_refs, 1, memory_order_acq_rel);
  xfr_entry_release(p->entry);
  p->entry = NULL;
}

/* The records of the zone through a writer.  KRS_E_INTERNAL is not the fault of the zone: g_trouble says it, and it is tried again */
static krs_rc_t zone_write(const pin_t *p, krs_sink_fn sink, uint8_t id[KRS_ID_LEN], uint64_t *size) {
  const char *why = "out of memory";
  krs_image_t *const im = krs_image_new(p->img, &p->o);
  krs_writer_t *const w = krs_writer_new(false, sink, NULL);
  krs_rc_t rc = KRS_E_INTERNAL;
  if (im && w) {
    krs_src_t src = krs_image_src(im);
    rc = krs_copy(&src, w, id, size, &why);
  }
  krs_writer_free(w);
  krs_image_free(im);
  if (rc == KRS_E_INTERNAL) atomic_store_explicit(&g_trouble, why, memory_order_release);
  return rc;
}

static size_t name_wire(const char *name, uint8_t out[CTL_KCR_NAME_MAX]) {
  const long n = write_uncompressed_name_ext(out, 0, CTL_KCR_NAME_MAX, name, true);
  return n > 0 ? (size_t)n : 0;
}

/* ---- the differences: each from the version that karidns-ctrl was told of before to the present one ---- */

#ifndef DIFFS_BYTES
#define DIFFS_BYTES 16777216               /* all of them; the oldest one goes first */
#endif
#define DIFF_MAX 1048576                   /* one of them, and no more than half of the zone */

static int id_sink(void *ud, const uint8_t *data, size_t len);

typedef struct diff_s {
  struct diff_s *chain, *next, *prev;
  uint16_t feeds;                          /* those that were told */
  uint16_t name_len;
  uint8_t name[CTL_KCR_NAME_MAX], from[KRS_ID_LEN], to[KRS_ID_LEN];
  size_t len, cap;
  uint8_t *b;
} diff_t;
static struct {
  diff_t *slot[1024], *head, *tail;
  size_t bytes;
} X;

static diff_t **diff_slot(const uint8_t *name, size_t len) {
  uint32_t h = 2166136261u;
  while (len--) h = (h ^ *name++) * 16777619u;
  return &X.slot[(h ^ (h >> 15)) & 1023];
}

static void diff_free(diff_t *d) {
  diff_t **s = diff_slot(d->name, d->name_len);
  while (*s && *s != d) s = &(*s)->chain;
  if (*s) {                                /* (else it was never put in) */
    *s = d->chain;
    if (d->prev) d->prev->next = d->next;
    else X.head = d->next;
    if (d->next) d->next->prev = d->prev;
    else X.tail = d->prev;
    X.bytes -= d->len + sizeof(*d);
  }
  free(d->b);
  free(d);
}

/* These feeds hear of another version of the zone, or that it has gone: what was said of a difference is over with that */
static void diffs_forget(uint16_t feeds, const uint8_t *name, size_t len) {
  for (diff_t *d = *diff_slot(name, len), *n; d; d = n) {
    n = d->chain;
    if (d->name_len != len || memcmp(d->name, name, len) != 0) continue;
    d->feeds &= (uint16_t)~feeds;
    if (!d->feeds) diff_free(d);
  }
}

static void diffs_free(uint16_t feeds) {
  for (diff_t *d = X.head, *n; d; d = n) {
    n = d->next;
    d->feeds &= (uint16_t)~feeds;
    if (!d->feeds) diff_free(d);
  }
}

static diff_t *diff_find(unsigned feed, const uint8_t *name, size_t len, const uint8_t from[KRS_ID_LEN]) {
  diff_t *d = *diff_slot(name, len);
  while (d && !(d->name_len == len && memcmp(d->name, name, len) == 0 && (d->feeds >> feed & 1) && memcmp(d->from, from, KRS_ID_LEN) == 0)) d = d->chain;
  return d;
}

/* The records of a zone, with a rest now and then: while nothing differs, nothing is written, and diff_sink() is not called */
static krs_rc_t rest_next(void *ud, krs_item_t *it) {
  static unsigned n;
  const krs_src_t *const s = ud;
  if ((++n & 255) == 0) rest();
  return L.over ? KRS_E_SINK : s->next(s->ud, it);
}
static const char *rest_why(const void *ud) {
  const krs_src_t *const s = ud;
  return s->why(s->ud);
}

static int diff_sink(void *ud, const uint8_t *data, size_t len) {
  diff_t *const d = ud;
  if (d->len + len > d->cap) return 1;     /* (no smaller than the zone is worth: it goes whole) */
  memcpy(d->b + d->len, data, len);
  d->len += len;
  rest();
  return L.over;
}

/* The version that p replaced, when it is still there.  To be asked for before p is read: that can take longer than a version is kept, and this one is the caller's (diff_make()) */
static keep_t *keep_of(const pin_t *p) {
  const zone_db_entry_t *const e = p->entry ? p->entry : p->body.entry;
  return e ? keep_take(e, 0) : NULL;
}

/* The version of p has just been read, has the content id `to` and that many octets.  Was the one before kept?  Then the difference, which nobody knows of yet; NULL: none.  Both have the settings that
 * hold now: were they others, nobody has a version with the id `from`, and no peer names it */
static diff_t *diff_make(keep_t *k, const pin_t *p, const uint8_t to[KRS_ID_LEN], uint64_t size) {
  const zone_version_t *const now = p->entry ? p->ver : p->body.ver;
  if (!k) return NULL;
  diff_t *d = calloc(1, sizeof(*d));
  pin_t o = { .img = k->v->image, .o = p->o };
  const char *why = "";
  uint64_t n;
  bool ok = d && k->v != now;
  if (ok) d->cap = size / 2 < DIFF_MAX ? (size_t)(size / 2) : DIFF_MAX;
  ok = ok && (d->b = malloc(d->cap + 1)) != NULL && zone_write(&o, id_sink, d->from, &n) == KRS_OK && memcmp(d->from, to, KRS_ID_LEN) != 0;
  if (ok) {
    krs_image_t *const a = krs_image_new(o.img, &o.o), *const b = krs_image_new(p->img, &p->o);
    if ((ok = a && b)) {
      const krs_src_t ia = krs_image_src(a), ib = krs_image_src(b);
      krs_src_t sa = { rest_next, rest_why, (void *)(uintptr_t)&ia }, sb = { rest_next, rest_why, (void *)(uintptr_t)&ib };
      ok = krs_diff_make(&sa, &sb, d->from, to, diff_sink, d, &n, &why) == KRS_OK;
    }
    krs_image_free(a);
    krs_image_free(b);
  }
  keep_drop(k);
  if (!ok) atomic_store_explicit(&g_trouble, NULL, memory_order_release);      /* (the zone goes whole then, and nothing waits for it) */
  if (!ok) {
    if (d) free(d->b);
    free(d);
    return NULL;
  }
  memcpy(d->to, to, KRS_ID_LEN);
  uint8_t *const less = realloc(d->b, d->len + 1);
  if (less) d->b = less;
  return d;
}

/* These feeds have heard of the version that it leads to */
static bool diff_say(diff_t *d, uint16_t feeds, const uint8_t *name, size_t len) {
  uint8_t b[CTL_KCR_HDR + 16 + 2 * KRS_ID_LEN + CTL_KCR_NAME_MAX];
  bool up = true;
  memcpy(d->name, name, len);
  d->name_len = (uint16_t)len;
  d->feeds = feeds;
  diff_t **const s = diff_slot(name, len);
  d->chain = *s;
  *s = d;
  d->prev = X.tail;
  if (X.tail) X.tail->next = d;
  else X.head = d;
  X.tail = d;
  X.bytes += d->len + sizeof(*d);
  for (unsigned i = 0; up && i < T.nfeeds; i++) if (feeds >> i & 1) up = put(b, ctl_kcr_put_diff(b, (uint16_t)i, name, len, d->from, d->to, d->len));
  while (up && X.bytes > DIFFS_BYTES && X.head) {
    diff_t *const old = X.head;
    for (unsigned i = 0; up && i < T.nfeeds; i++) if (old->feeds >> i & 1) up = put(b, ctl_kcr_put_diff(b, (uint16_t)i, old->name, old->name_len, old->from, old->to, 0));
    diff_free(old);
  }
  return up;
}

/* ---- what is said of the zones ---- */

/* What is known of the age of the zone now.  A moment that is made from a time of day moves within a second */
static void age_note(pub_zone_t *z, bool old, ctl_when_t when) {
  if (!old) when = dns_mono_ms();
  else if (z->old && !ctl_when_after(when, z->when, 999) && !ctl_when_after(z->when, when, 999)) return;
  if (old || z->old) z->old_said = 0;
  z->old = old;
  z->when = when;
}

/* A secondary zone cannot be looked at now: another version is being installed, or waits for its turn.  For a while its feeds are as old as this look; then it is an exception, and they go on */
static void age_unseen(pub_zone_t *z) {
  if (!z->old && !ctl_when_after(z->when, dns_mono_ms() - UNSEEN_MS, 0)) age_note(z, true, z->when);
}


static bool say_gone(unsigned feed, const char *name) {
  uint8_t b[CTL_KCR_WANT_MAX], w[CTL_KCR_NAME_MAX];
  T.feed[feed].owed = true;
  const size_t n = name_wire(name, w);
  diffs_forget((uint16_t)(1u << feed), w, n);
  return put(b, ctl_kcr_put_gone(b, (uint16_t)feed, w, n));
}

#define SECONDARY_LOOK 20000               /* secondary zones that are looked at in one tick, a few ms */

/* ---- a relay: the zones of a feed that this server takes, given on as they came (docs/kdctl1-spec.md 13.5, "A relay") ---- */

#ifndef RELAY_WAIT_MS
#define RELAY_WAIT_MS 5000                 /* so long a new manifest waits for its zones; what is not here then is unavailable for the moment */
#endif

/* A name of the manifest in force: none is ever left out, because whoever takes this feed deletes what it does not name */
typedef struct {
  const uint8_t *name;                     /* in the manifest */
  uint16_t name_len;
  bool there, due;                         /* it is served here with the id of the manifest; it is to be looked at */
  bool taken;                              /* something else here has the name */
  bool wait;                               /* the version of the manifest is still on its way, and karidns-ctrl has not heard yet that the one before is no longer given */
  bool said, said_there;                   /* karidns-ctrl knows it; ... and as what */
  bool tell;                               /* ... with the id of another manifest */
  bool has;                                /* id, serial and size are those of the version with this entry and publish_order */
  bool old, old_in, old_said;              /* as in pub_zone_t */
  bool present;                            /* the upstream has it, with the content id want */
  ctl_when_t when;
  uint64_t entry, order, size, set;        /* set: a hash of its settings */
  uint32_t serial;
  uint8_t id[KRS_ID_LEN], want[KRS_ID_LEN];
} rel_zone_t;

static struct {
  bool have, lost;                         /* r is held; the replicate has no manifest any more, and that is the last one that it had */
  repl_relay_t r;
  rel_zone_t *z;                           /* in the order of the manifest */
  uint32_t *slot;                          /* open addressing, index + 1 */
  size_t n, mask, ndue, at, look;          /* at: the next one that may be due; look: where the look for those that expire goes on */
  size_t missing, there, waits;
  int64_t since, whole;                    /* the manifest came; the last COMPLETE */
} G[KARIDNS_FEEDS_MAX];

static void relay_free(unsigned i) {
  if (G[i].have) repl_relay_drop(&G[i].r);
  free(G[i].z);
  free(G[i].slot);
  memset(&G[i], 0, sizeof(G[i]));
}

static uint32_t wire_hash(const uint8_t *p, size_t n) {
  uint32_t h = 2166136261u;
  while (n--) h = (h ^ *p++) * 16777619u;
  return h ^ (h >> 15);
}

static rel_zone_t *relay_find(unsigned i, const uint8_t *name, size_t len) {
  if (!G[i].slot) return NULL;
  for (size_t k = wire_hash(name, len) & G[i].mask; G[i].slot[k]; k = (k + 1) & G[i].mask) {
    rel_zone_t *const z = &G[i].z[G[i].slot[k] - 1];
    if (z->name_len == len && memcmp(z->name, name, len) == 0) return z;
  }
  return NULL;
}

static void relay_due(unsigned i, rel_zone_t *z) {
  if (z->due) return;
  z->due = true;
  G[i].ndue++;
}

/* Another manifest is in force, or the same one was confirmed again.  What the new one does not name any more has gone.  false: no memory, and it is tried again */
static bool relay_take(unsigned i, const repl_relay_t *r) {
  uint8_t b[CTL_KCR_WANT_MAX];
  const size_t n = (size_t)repl_manifest_count(r->manifest);
  if (G[i].have && memcmp(repl_manifest_id(r->manifest), repl_manifest_id(G[i].r.manifest), KRM_ID_LEN) == 0 && G[i].n == n) {      /* (the rows point into the one that is held) */
    G[i].r.state = r->state;
    G[i].r.confirmed = r->confirmed;
    for (size_t k = 0; k < G[i].n; k++) relay_due(i, &G[i].z[k]);
    repl_relay_t d = *r;
    repl_relay_drop(&d);
    return true;
  }
  size_t slots = 16, k = 0, o = 0, there = 0, missing = 0;
  while (slots < n * 2) slots *= 2;
  rel_zone_t *const z = calloc(n + 1, sizeof(*z));
  uint32_t *const slot = calloc(slots, sizeof(*slot));
  if (!z || !slot) {
    free(z);
    free(slot);
    atomic_store_explicit(&g_trouble, "out of memory", memory_order_release);
    return false;
  }
  krm_entry_t e;
  for (repl_cursor_t c = { 0 }; k < n && repl_manifest_next(r->manifest, &c, &e); k++) {      /* both in the same order: what the new one does not have stands in front of the next one that both have */
    rel_zone_t *const old = relay_find(i, e.name, e.name_len);
    if (old) {
      z[k] = *old;
      z[k].tell = z[k].tell || memcmp(old->want, e.id, KRS_ID_LEN) != 0;
      old->name_len = 0;                       /* (taken over) */
    }
    z[k].name = e.name;
    z[k].name_len = e.name_len;
    z[k].present = e.state == KRM_PRESENT;
    memcpy(z[k].want, e.id, KRS_ID_LEN);
    z[k].there = z[k].present && z[k].there && !z[k].tell;
    z[k].wait = false;
    there += z[k].there;
    missing += z[k].present && !z[k].there;
    z[k].due = true;
    size_t s = wire_hash(e.name, e.name_len) & (slots - 1);
    while (slot[s]) s = (s + 1) & (slots - 1);
    slot[s] = (uint32_t)(k + 1);
  }
  for (; o < G[i].n && !L.over; o++) {
    const rel_zone_t *const g = &G[i].z[o];
    if (!g->name_len || !g->said) continue;
    T.feed[i].owed = true;
    diffs_forget((uint16_t)(1u << i), g->name, g->name_len);
    (void)put(b, ctl_kcr_put_gone(b, (uint16_t)i, g->name, g->name_len));
  }
  if (G[i].have) repl_relay_drop(&G[i].r);
  free(G[i].z);
  free(G[i].slot);
  G[i].have = true;
  G[i].r = *r;
  G[i].z = z;
  G[i].slot = slot;
  G[i].mask = slots - 1;
  G[i].n = G[i].ndue = k;
  G[i].at = G[i].look = 0;
  G[i].there = there;
  G[i].missing = missing;
  G[i].waits = 0;
  G[i].since = dns_mono_ms();
  T.feed[i].owed = true;                   /* (an empty one is a list too) */
  return true;
}

/* does the feed that this relay gives on have the entry? */
static bool relay_has(unsigned i, const zone_db_entry_t *e) {
  const char *const feed = e->source == ZONE_SRC_REPLICA ? atomic_load_explicit(&zone_xr(e)->replica_feed, memory_order_acquire) : NULL;
  return feed && strcasecmp(feed, T.feed[i].relay) == 0;
}

/* The version of a zone of the feed that is served here, held, with the settings that came with it.  PIN_NONE: there is none that may be given on.  p->order, *entry: which one it is */
static pin_rc_t relay_pin(unsigned i, const char *name, pin_t *p, uint64_t *entry, bool *taken) {
  const char *const view = T.view[T.feed[i].view].name;
  memset(p, 0, sizeof(*p));
  p->o.apex = name;
  p->when = CTL_WHEN_NEVER;
  *entry = 0;
  *taken = false;
  rcu_aux_read_lock();
  server_config_t *const cfg = acquire_config_snapshot();
  zone_db_snapshot_t *const snap = acquire_zone_snapshot();
  pin_rc_t rc = cfg && snap && cfg->generation == T.gen && snap->built_gen == T.gen ? PIN_NONE : PIN_LATER;
  zone_db_entry_t *const e = rc == PIN_NONE ? snapshot_get_zone_in_view(snap, view, name) : NULL;
  *taken = e && !relay_has(i, e);
  if (e && !*taken && zone_expiry_state(cfg, e) != ZX_EXPIRED) {
    if (pthread_mutex_trylock(&e->writer_lock) != 0) {      /* (its next version is being installed; the settings and the data belong together) */
      rc = PIN_LATER;
    } else {
      const char *text = NULL;
      size_t len = 0;
      zone_ext_shared_t *const sh = zone_xr(e)->rx_sh;
      const int64_t confirmed = atomic_load_explicit(&zone_xr(e)->replica_confirmed, memory_order_acquire);
      zone_version_t *const v = atomic_load_explicit(&e->rcu.active, memory_order_acquire);
      p->order = atomic_load_explicit(&e->publish_order, memory_order_seq_cst);
      *entry = e->id;
      if (v && img_set(p, v->image) && sh && sh->key && xfr_rx_key_split(sh->key, sh->key_len, &text, &len) == 1) {
        p->sh = zone_ext_shared_ref(sh);
        p->o.settings = text;
        p->o.settings_len = len;
        if (confirmed) p->when = confirmed;
        xfr_entry_hold(e);
        atomic_fetch_add_explicit(&v->xfr_refs, 1, memory_order_acq_rel);
        p->entry = e;
        p->ver = v;
        rc = PIN_OK;
      }
      pthread_mutex_unlock(&e->writer_lock);
    }
  }
  rcu_aux_read_unlock();
  return rc;
}

/* false: not now */
static bool relay_look(unsigned i, rel_zone_t *z) {
  uint8_t b[CTL_KCR_WANT_MAX];
  char name[DNS_NAME_TEXT_SIZE];
  size_t next;
  uint64_t entry;
  bool taken = false;
  pin_t p = { 0 };
  diff_t *d = NULL;
  const pin_rc_t pr = expand_wire_name_to_buffer(z->name, z->name_len, 0, &next, name, sizeof(name)) > 0 ? relay_pin(i, name, &p, &entry, &taken) : PIN_NONE;
  if (pr == PIN_LATER) return false;
  if (pr == PIN_OK && !(z->has && z->entry == entry && z->order == p.order)) {
    const uint64_t set = hash_more(HASH_START, p.o.settings, p.o.settings_len);
    keep_t *const k = z->has && z->said && z->said_there && z->set == set ? keep_of(&p) : NULL;
    const krs_rc_t rc = zone_write(&p, id_sink, z->id, &z->size);
    z->has = rc == KRS_OK;
    if (rc == KRS_E_INTERNAL || rc == KRS_E_SINK) {
      if (k) keep_drop(k);
      pin_drop(&p);
      return false;
    }
    z->set = set;
    z->entry = entry;
    z->order = p.order;
    z->serial = p.serial;
    if (z->has) d = diff_make(k, &p, z->id, z->size);
    else if (k) keep_drop(k);
  }
  if (pr == PIN_OK) pin_drop(&p);
  if (pr != PIN_OK && entry) {             /* (it has no data, or its settings are not known: until it has another version) */
    z->has = false;
    z->entry = entry;
    z->order = p.order;
  }
  z->due = false;
  z->taken = taken;
  G[i].waits -= z->wait;
  G[i].ndue--;
  /* an older version than that of the manifest is given to nobody: whoever has the newer one would go back */
  G[i].there -= z->there;
  G[i].missing -= z->present && !z->there;
  z->there = pr == PIN_OK && z->has && z->present && memcmp(z->id, z->want, KRS_ID_LEN) == 0;
  G[i].there += z->there;
  G[i].missing += z->present && !z->there;
  const bool old = z->there && ctl_when_after(G[i].r.confirmed, p.when, 0);
  if (old != z->old || p.when != z->when) z->old_said = false;
  z->old = old;
  z->when = p.when;
  /* the older version is here, and the one of a new manifest comes in a moment: until then nothing is said, and the feed has no new list.  So the new one follows the one that karidns-ctrl knows, and goes
   * as a difference */
  z->wait = !z->there && z->present && pr == PIN_OK && z->has && z->said && z->said_there && dns_mono_ms() - G[i].since < RELAY_WAIT_MS;
  G[i].waits += z->wait;
  if (z->wait || (z->said && z->said_there == z->there && !(z->tell && z->there))) {
    if (d) free(d->b);
    free(d);
    return true;
  }
  T.feed[i].owed = true;
  diffs_forget((uint16_t)(1u << i), z->name, z->name_len);
  z->said = put(b, ctl_kcr_put_zone(b, (uint16_t)i, z->name, z->name_len, z->serial, z->size, z->there ? z->id : NULL));
  z->said_there = z->there;
  z->tell = false;
  if (!z->there) z->old_in = z->old_said = false;
  if (d && z->there && z->said) return diff_say(d, (uint16_t)(1u << i), z->name, z->name_len);
  if (d) free(d->b);
  free(d);
  return z->said;
}

/* One zone of a relay that is due.  false: there is none, or not now */
static bool relays_step(void) {
  for (unsigned i = 0; i < T.nfeeds; i++) {
    for (int tries = 0; G[i].ndue && tries < 8; tries++) {      /* (a zone whose next version is being installed holds up nobody) */
      while (G[i].at >= G[i].n || !G[i].z[G[i].at].due) G[i].at = G[i].at + 1 < G[i].n ? G[i].at + 1 : 0;
      if (relay_look(i, &G[i].z[G[i].at++])) return true;
    }
  }
  return false;
}

/* The zones are still being looked at for the last state, or karidns-ctrl has not heard yet how old they are by it.  The same manifest, confirmed again, waits for that: else a feed whose zones take longer to
 * be looked at than an upstream takes to confirm them would never be confirmed */
static bool feed_when(unsigned i, ctl_when_t *when, bool *origin);
static bool relay_busy(unsigned i, const repl_manifest_t *m) {
  ctl_when_t when;
  bool origin;
  if (!G[i].have || memcmp(repl_manifest_id(m), repl_manifest_id(G[i].r.manifest), KRM_ID_LEN) != 0) return false;
  return !feed_when(i, &when, &origin) || (!T.feed[i].owed && !(T.feed[i].aged && T.feed[i].age == when));
}

/* Once a second: the manifests, and the zones that expire (nobody publishes that) */
static void relays_tick(void) {
  for (unsigned i = 0; i < T.nfeeds && !L.over; i++) {
    repl_relay_t r;
    if (!T.feed[i].relay[0]) continue;
    if (repl_relay_get(T.view[T.feed[i].view].name, T.feed[i].relay, &r)) {
      G[i].lost = false;
      /* (the same state: every zone is as old against the others as it was, but all of them were confirmed again) */
      if (G[i].have && r.state == G[i].r.state) G[i].r.confirmed = r.confirmed, repl_relay_drop(&r);
      else if (G[i].have && relay_busy(i, r.manifest)) repl_relay_drop(&r);
      else if (!relay_take(i, &r)) repl_relay_drop(&r);
    } else {                               /* (its names stay: karidns-ctrl knows them, and has to hear which of them have gone) */
      G[i].lost = true;
    }
    rcu_aux_read_lock();
    server_config_t *const cfg = acquire_config_snapshot();
    zone_db_snapshot_t *const snap = acquire_zone_snapshot();
    for (size_t k = 0; k < G[i].n && k < SECONDARY_LOOK; k++) {
      if (G[i].look >= G[i].n) G[i].look = 0;
      rel_zone_t *const z = &G[i].z[G[i].look++];
      char name[DNS_NAME_TEXT_SIZE];
      size_t next;
      if (z->wait && dns_mono_ms() - G[i].since >= RELAY_WAIT_MS) relay_due(i, z);
      if (z->due || !z->present || expand_wire_name_to_buffer(z->name, z->name_len, 0, &next, name, sizeof(name)) <= 0) continue;
      zone_db_entry_t *const e = snapshot_get_zone_in_view(snap, T.view[T.feed[i].view].name, name);
      const bool has = e && relay_has(i, e), may = has && zone_expiry_state(cfg, e) != ZX_EXPIRED;
      if (may ? z->entry != e->id || z->order != atomic_load_explicit(&e->publish_order, memory_order_seq_cst) || (!z->there && z->has && memcmp(z->id, z->want, KRS_ID_LEN) == 0)
              : z->there || z->wait || z->taken != (e && !has)) relay_due(i, z);
    }
    rcu_aux_read_unlock();
  }
}

/* a replica was published */
static void relays_news(unsigned vi, const char *name) {
  uint8_t w[CTL_KCR_NAME_MAX];
  size_t len = 0;
  for (unsigned i = 0; i < T.nfeeds; i++) {
    if (!T.feed[i].relay[0] || T.feed[i].view != vi) continue;
    if (!len) len = name_wire(name, w);
    rel_zone_t *const z = relay_find(i, w, len);
    if (z) relay_due(i, z);
  }
}

static const char *relay_state(unsigned i, int64_t now) {
  if (!G[i].have || G[i].lost) return "its replicate has not had a whole list since the start";
  if (G[i].ndue) return "zones are still to be read";
  if (G[i].waits || (G[i].missing && now - G[i].since < RELAY_WAIT_MS)) return "the zones of a new list are still being fetched";
  return T.feed[i].owed && G[i].whole && now - G[i].whole < REPL_NEWS_MS ? "zones are still being fetched" : NULL;
}

/* ---- the ages (docs/kdctl1-spec.md 13.5, "The age") ---- */

/* The moment of a feed: the last one at which each zone of it was known to be the present one, but for those that are said to be older, each with a moment of its own.  It never goes back while the feed
 * stays the same.  true: that is known.  *origin: all of its zones begin here, and it has the age 0 */
static bool feed_when(unsigned i, ctl_when_t *when, bool *origin) {
  *origin = false;
  if (T.feed[i].relay[0]) {                /* as the upstreams have said; which zones are older is known when each was looked at after that */
    *when = G[i].have && (G[i].there || !G[i].n) ? G[i].r.confirmed : CTL_WHEN_NEVER;      /* (it names zones and has none of them: that is no list, and whoever takes this feed goes on to its next upstream) */
    return G[i].ndue == 0;
  }
  *when = dns_mono_ms();
  *origin = true;
  for (size_t k = 0; k < T.n; k++) {
    const pub_zone_t *const z = &T.zone[k];
    if (!z->sec || !((z->said & ~z->off) >> i & 1)) continue;
    *origin = false;
    if (z->set && !z->old && ctl_when_after(*when, z->when, 0)) *when = z->when;
  }
  return true;
}

/* One zone: is it older than its feed, and since when?  in, said: what karidns-ctrl has heard, and whether that is the present moment.  1: it was said; 0: there is nothing to say; -1: the connection is over */
static int old_say(unsigned i, const uint8_t *name, size_t len, bool old, ctl_when_t when, bool in, bool said) {
  uint8_t b[CTL_KCR_WANT_MAX];
  if (old ? in && said : !in) return 0;
  uint32_t age = old ? ctl_age(dns_mono_ms(), when) : CTL_AGE_NONE;
  if (old && age == CTL_AGE_NONE) age = CTL_AGE_MAX;      /* (nobody has ever confirmed it: as old as can be) */
  return put(b, ctl_kcr_put_old(b, (uint16_t)i, name, len, age)) ? 1 : -1;
}

/* All that karidns-ctrl hears of ages goes out here.  First each zone that is older than the feed, or is not any more, whatever the reason; then the moment of the feed, for which that is right.  While that
 * is not known, or zones have been said and their set is not whole, nothing is said: the last age stands, and the time runs at karidns-ctrl.  set: a whole set, its COMPLETE stands behind it */
static bool ages_say(unsigned i, int64_t now, bool set) {
  pub_feed_t *const f = &T.feed[i];
  const uint16_t bit = (uint16_t)(1u << i);
  uint8_t b[CTL_KCR_WANT_MAX], w[CTL_KCR_NAME_MAX];
  ctl_when_t when;
  bool origin;
  int r;
  if (!set && (f->owed || now - f->age_at < REPL_NEWS_MS)) return true;
  if (!feed_when(i, &when, &origin)) return true;
  f->age_at = now;
  for (size_t k = 0; f->relay[0] && when != CTL_WHEN_NEVER && k < G[i].n; k++) {
    rel_zone_t *const z = &G[i].z[k];
    if (!z->said || !z->said_there) continue;      /* (what is unavailable has no age) */
    if ((r = old_say(i, z->name, z->name_len, z->old, z->when, z->old_in, z->old_said)) < 0) return false;
    if (r) z->old_in = z->old, z->old_said = true;
  }
  for (size_t k = 0; !f->relay[0] && k < T.n; k++) {
    pub_zone_t *const z = &T.zone[k];
    if (!((z->said & ~z->off) & bit) || !z->set || !(z->sec || (z->old_in & bit))) continue;
    const bool old = z->sec && z->old;     /* (one that is a primary zone now begins here) */
    if ((r = old_say(i, w, name_wire(z->name, w), old, z->when, (z->old_in & bit) != 0, (z->old_said & bit) != 0)) < 0) return false;
    if (!r) continue;
    z->old_said |= bit;
    z->old_in = old ? z->old_in | bit : z->old_in & (uint16_t)~bit;
  }
  if (origin ? !f->aged : !set && f->aged && when == f->age) return true;
  f->aged = !origin;
  f->age = when;
  const uint32_t age = origin ? 0 : ctl_age(dns_mono_ms(), when);
  return put(b, ctl_kcr_put_age(b, (uint16_t)i, !origin && age == 0 ? 1 : age));      /* (0 is said only where the zones begin) */
}

static int id_sink(void *ud, const uint8_t *data, size_t len) {
  (void)ud;
  (void)data;
  (void)len;
  rest();
  return L.over;
}

/* Has the zone changed?  Then the feeds are told.  false: not now, and it is still due */
static bool zone_look(pub_zone_t *z) {
  uint8_t id[KRS_ID_LEN], b[CTL_KCR_WANT_MAX], w[CTL_KCR_NAME_MAX];
  uint64_t size = 0;
  pin_t p;
  if (!z->feeds) return true;              /* (it has left them) */
  pin_rc_t pr = pin_take(z, &p);
  if (pr != PIN_LATER) {
    z->query = p.query;
    z->expired = p.expired;
    age_note(z, p.old, p.when);
  }
  if (pr != PIN_LATER && p.order == z->order && p.set == z->set && !(z->feeds & ~z->said)) {
    pin_drop(&p);
    return true;
  }
  if (pr == PIN_OK) pr = pin_data(z, &p);
  if (pr != PIN_OK) pin_drop(&p);
  if (pr == PIN_LATER) return false;
  bool there = pr == PIN_OK;
  diff_t *d = NULL;
  if (there) {
    if (p.body.stored) g_read_us += (int64_t)((uint64_t)p.img->total_size * 1000000 / READ_RATE);
    keep_t *const k = z->said && z->set == p.set ? keep_of(&p) : NULL;
    const krs_rc_t rc = zone_write(&p, id_sink, id, &size);
    if (rc == KRS_OK) d = diff_make(k, &p, id, size);
    else if (k) keep_drop(k);
    pin_drop(&p);
    if (rc == KRS_E_INTERNAL || rc == KRS_E_SINK) return false;
    there = rc == KRS_OK;
  }
  z->order = p.order;
  z->set = there ? p.set : 0;
  z->said = 0;
  const size_t n = name_wire(z->name, w);
  diffs_forget(z->feeds, w, n);
  for (unsigned i = 0; i < T.nfeeds; i++) {
    if (!(z->feeds >> i & 1)) continue;
    T.feed[i].owed = true;
    z->known |= (uint16_t)(1u << i);
    if (!put(b, ctl_kcr_put_zone(b, (uint16_t)i, w, n, p.serial, size, there && !(z->off >> i & 1) ? id : NULL))) break;
    z->said |= (uint16_t)(1u << i);
    if (!there || (z->off >> i & 1)) z->old_in &= (uint16_t)~(1u << i), z->old_said &= (uint16_t)~(1u << i);      /* (that ends with it) */
  }
  if (d && !L.over && (z->feeds & ~z->off)) return diff_say(d, z->feeds & (uint16_t)~z->off, w, n);
  if (d) free(d->b);
  free(d);
  return !L.over;
}

/* ---- a zone that karidns-ctrl wants ---- */

static struct {
  uint8_t b[CTL_KCR_HDR + 8 + CTL_KCR_DATA_MAX];
  size_t len;
} S;

static bool data_put(void) {
  const size_t n = S.len;
  S.len = 0;
  return n == 0 || put(S.b, ctl_kcr_put_data(S.b, L.token, n));
}

static int data_sink(void *ud, const uint8_t *data, size_t len) {
  (void)ud;
  while (len) {
    const size_t n = len < CTL_KCR_DATA_MAX - S.len ? len : CTL_KCR_DATA_MAX - S.len;
    memcpy(S.b + CTL_KCR_HDR + 8 + S.len, data, n);
    S.len += n;
    data += n;
    len -= n;
    if (S.len == CTL_KCR_DATA_MAX && !data_put()) return 1;
  }
  rest();
  return L.over || L.cancel;
}

/* ... of a relay: the version that was looked at last, and no other one */
static pin_rc_t relay_want(char name[DNS_NAME_TEXT_SIZE], pin_t *p) {
  size_t next;
  uint64_t entry;
  rel_zone_t *const z = relay_find(L.feed, L.zone, L.zone_len);
  if (!z || !z->there || expand_wire_name_to_buffer(z->name, z->name_len, 0, &next, name, DNS_NAME_TEXT_SIZE) <= 0) return PIN_NONE;
  bool taken;
  const pin_rc_t pr = relay_pin(L.feed, name, p, &entry, &taken);
  if (pr != PIN_OK || (entry == z->entry && p->order == z->order)) return pr;
  pin_drop(p);
  relay_due(L.feed, z);
  return PIN_LATER;
}

/* The zone of the WANT, as it is now, when it is still in the feed.  false: not now.  Data that cannot be read now (the loader is away) is no reason to wait: the END says that it failed, which says
 * nothing about the feed, and karidns-ctrl leaves the zone out of the batch.  The peer has it in its manifest, and asks again */
static bool want_serve(void) {
  uint8_t id[KRS_ID_LEN] = { 0 }, b[CTL_KCR_WANT_MAX];
  char name[DNS_NAME_TEXT_SIZE];
  uint64_t size = 0;
  size_t next;
  uint8_t status = CTL_KCR_NOT_THERE;
  pin_t p = { 0 };
  const pub_zone_t *const z = L.feed < T.nfeeds && expand_wire_name_to_buffer(L.zone, L.zone_len, 0, &next, name, sizeof(name)) > 0
                                  ? table_find(&T, T.feed[L.feed].view, name) : NULL;
  const bool relay = L.feed < T.nfeeds && T.feed[L.feed].relay[0];
  pin_rc_t pr = relay && !L.cancel ? relay_want(name, &p) : L.cancel || !z || !((z->feeds & ~z->off) >> L.feed & 1) ? PIN_NONE : pin_take(z, &p);
  if (pr == PIN_LATER && !relay) return false;
  if (pr == PIN_OK && !relay && (pr = pin_data(z, &p)) != PIN_OK) pin_drop(&p);
  if (pr == PIN_LATER) status = CTL_KCR_FAILED;
  if (pr == PIN_OK) {
    if (p.body.stored) g_read_us += (int64_t)((uint64_t)p.img->total_size * 1000000 / READ_RATE);
    S.len = 0;
    L.serving = true;
    L.sent = 0;
    L.slow = 0;
    status = CTL_KCR_FAILED;
    /* how old the version is that goes out, by what was true when it was taken (p.when): the peer can hear of it before it has a list with it.  0: it begins here, and nothing else says that */
    const bool begins = !relay && !z->sec;
    uint32_t age = begins ? 0 : ctl_age(dns_mono_ms(), p.when);
    if (!begins && age == 0) age = 1;
    /* (the version that was looked at last is still the present one, and the peer has the one before) */
    const diff_t *const d = relay || (p.order == z->order && p.set == z->set) ? diff_find(L.feed, L.zone, L.zone_len, L.has) : NULL;
    if (d) {
      if (put(b, ctl_kcr_put_begin(b, L.token, CTL_KCR_KRD1, age)) && data_sink(NULL, d->b, d->len) == 0 && data_put()) status = CTL_KCR_OK;
      size = d->len;                       /* (of what was sent; the id is that of the version that it makes) */
      memcpy(id, d->to, KRS_ID_LEN);
    } else if (put(b, ctl_kcr_put_begin(b, L.token, CTL_KCR_WHOLE, age)) && zone_write(&p, data_sink, id, &size) == KRS_OK && data_put()) status = CTL_KCR_OK;
    L.serving = false;
    pin_drop(&p);
  }
  L.want = false;                          /* (first: the next WANT can come as soon as this END is there) */
  return put(b, ctl_kcr_put_end(b, L.token, status, size, id));
}

/* ---- the state of a set ---- */

/* Of all views: NULL, or why the zones that are there now say nothing about the configuration */
static const char *server_state(const server_config_t *cfg, const zone_db_snapshot_t *snap) {
  if (!atomic_load_explicit(&g_privilege_drop_complete, memory_order_acquire) || !cfg || !snap) return "the start is not over";
  if (atomic_load_explicit(&g_reloading, memory_order_acquire)) return "a reload is under way";      /* (it makes the snapshot first, and reads the files that have changed after that) */
  return snap->built_gen != cfg->generation ? "the zones could not be made from the configuration in force (no memory)" : NULL;
}

const char *repl_set_state(const char *view, uint64_t *token) {
  bool db = false;
  rcu_aux_read_lock();
  const server_config_t *const cfg = acquire_config_snapshot();
  const view_config_t *v = cfg ? cfg->views : NULL;
  const char *why = server_state(cfg, acquire_zone_snapshot());
  *token = cfg ? cfg->generation : 0;
  while (v && strcasecmp(v->name, view) != 0) v = v->next;
  if (!why && !v) why = "the view is not in the configuration in force";
  if (!why) db = g_db && cfg->database.enabled && !v->database_none;
  rcu_aux_read_unlock();
  if (db) {
    uint64_t t = 0;
    why = g_db->state(view, &t);
    *token = hash_more(hash_more(HASH_START, token, sizeof(*token)), &t, sizeof(t)) | 1;
  }
  return why ? why : atomic_load_explicit(&g_trouble, memory_order_acquire);
}

/* Before the first whole set of a feed: the names of the zones of a database are known long before their data.  While that comes, a set would be another one every second; when no more has
 * come for a while, those that are left are unavailable, as they are later at once (and those that were refused are it now) */
static bool data_comes(pub_feed_t *f, unsigned i, int64_t now) {
  size_t n = 0;
  if (f->told || !T.view[f->view].db) return false;
  for (size_t k = 0; k < T.n; k++) n += (T.zone[k].feeds >> i & 1) && !T.zone[k].conf && !T.zone[k].sec && T.zone[k].set == 0 && T.zone[k].order == 0;
  if (n != f->lack || !f->lack_since) {
    f->lack = n;
    f->lack_since = now;
  }
  return n && now - f->lack_since < REPL_LATE_MS;
}

/* Are all members of the catalog zones of a view made, from the versions that those have now?  NULL: yes.  A catalog zone that cannot be used from the start on has none of its members here, and nobody
 * may take that for "there are none"; after a good version a broken one changes nothing (RFC 9432 section 5.1) */
static const char *catalogs_state(const pub_view_t *v) {
  static char why[DNS_NAME_TEXT_SIZE + 80];
  if (v->ncat && catalog_recheck_pending()) return "the members of the catalog zones are being looked at again";
  for (size_t i = 0; i < v->ncat; i++) {
    zone_db_entry_t *const own = i < v->ncat1 ? NULL : g_db->secondary(v->name, v->cat[i]);
    rcu_aux_read_lock();
    const zone_db_entry_t *const e = i < v->ncat1 ? snapshot_get_zone_in_view(acquire_zone_snapshot(), v->name, v->cat[i]) : own;
    const uint64_t order = e ? atomic_load_explicit(&e->publish_order, memory_order_seq_cst) : 0;
    const uint64_t made = e ? atomic_load_explicit(&zone_xr(e)->catalog_made, memory_order_acquire) : 0;
    rcu_aux_read_unlock();
    if (own) xfr_entry_release(own);
    if (made && made == order) continue;
    snprintf(why, sizeof(why), order ? "the members of the catalog zone '%s' are not made, or it cannot be used" : "the catalog zone '%s' has not been received yet", v->cat[i]);
    return why;
  }
  return NULL;
}

/* What a feed with secondary zones waits for, before the names are compared.  One that names its zones: only when some of them are such, or are nowhere: a member that is not made yet has not gone */
static const char *secondaries_state(pub_feed_t *f, unsigned i) {
  if (f->names_at != T.changes) {
    f->names_at = T.changes;
    f->sec = f->lost = f->secs;
    for (int k = 0; !f->lost && k < f->nzones; k++) {
      const pub_zone_t *const z = table_find(&T, f->view, f->zones[k]);
      if (!z || !(z->feeds >> i & 1)) f->lost = f->sec = true;
      else f->sec = f->sec || z->sec;
    }
  }
  if (!f->sec) return NULL;
  if (g_db && !g_db->restored()) return "the stored copies of the secondary zones are still being read";
  const char *const why = f->lost ? catalogs_state(&T.view[f->view]) : NULL;
  if (why || atomic_load_explicit(&g_zone_db_rebuild_gen, memory_order_seq_cst) == T.names) return why;      /* (after the catalogs: a mark that is there counts for names that were read later) */
  T.gen = 0;                               /* (the table is made again) */
  return "its zones are being listed";
}

/* NULL: the set of the feed is whole, and karidns-ctrl has heard all of it */
static const char *feed_state(pub_feed_t *f, unsigned i, int64_t now) {
  pub_view_t *const v = &T.view[f->view];
  uint64_t token;
  const char *why = repl_set_state(v->name, &token);
  if (why || f->relay[0]) return why ? why : relay_state(i, now);
  if ((why = secondaries_state(f, i)) != NULL) return why;
  if (token != v->token) {
    if (v->db) v->walked = false;
    else T.gen = 0;                        /* (the table is made again) */
  }
  if (token != v->token || (v->db && !v->walked)) return W.bad ? "a record of the zone store cannot be read" : "its zones are being listed";
  if (T.must) return "zones are still to be read";
  return data_comes(f, i, now) ? "the data of its zones is still coming from the database" : NULL;
}

/* A whole set is said to be one, when it is */
static void sets_look(void) {
  for (unsigned i = 0; i < T.nfeeds && !L.over; i++) {
    pub_feed_t *const f = &T.feed[i];
    uint8_t b[64];
    const int64_t now = dns_mono_ms();
    if (!ages_say(i, now, false)) return;
    const char *const why = feed_state(f, i, now);
    if (why) {
      const uint64_t said = hash_text(HASH_START, why) | 1;
      if (!f->since) f->since = now;
      if (said == f->said || now - f->since < REPL_LATE_MS) continue;
      f->said = said;
      f->since = now;
      syslog(LOG_WARNING, "[CTRL] (ctrl.feed.incomplete) feed '%s' has had no complete set for %d s: %s.  Peers keep the set they have", f->name, REPL_LATE_MS / 1000, why);
      continue;
    }
    if (f->owed && f->relay[0]) G[i].whole = now;
    if (f->owed && (!ages_say(i, now, true) || !put(b, ctl_kcr_put_complete(b, (uint16_t)i)))) return;
    if (!f->told || f->said) {
      size_t n = 0, no = 0, nq = 0;
      char query[100] = "";
      for (size_t k = 0; k < T.n; k++) if (T.zone[k].feeds >> i & 1) n++, no += T.zone[k].set == 0 || (T.zone[k].off >> i & 1), nq += T.zone[k].query;
      if (f->relay[0]) n = G[i].n, no = n - G[i].there;
      if (nq) snprintf(query, sizeof(query), "; %zu of them %s an allow-query of %s own, which does not go with %s", nq, nq == 1 ? "has" : "have", nq == 1 ? "its" : "their", nq == 1 ? "it" : "them");
      syslog(LOG_NOTICE, "[CTRL] feed '%s' has %s complete set%s: %zu zone%s, %zu of them unavailable%s", f->name, f->told ? "a" : "its first", f->told ? " again" : "", n, n == 1 ? "" : "s", no, query);
    }
    if (f->owed) f->whole = time(NULL);
    f->owed = false;
    f->told = true;
    f->said = 0;
    f->since = 0;
  }
}

/* ---- karictl replstatus ---- */

#define STATUS_SHARE 50                    /* it takes that part of the time at most, however many zones there are */
#define STALE_AGE 120                      /* seconds: an upstream that is there confirms a feed every 30 s */

static void first_name(char out[256], const char *name) { if (!out[0]) snprintf(out, 256, "%s", name); }

/* the zones of a feed that nobody has confirmed for long, and the one of them that has waited longest */
typedef struct { size_t n; ctl_when_t when; char name[256]; } late_t;
static void late_note(late_t *l, int64_t now, ctl_when_t when, const char *name) {
  const uint32_t age = ctl_age(now, when);
  if (age <= STALE_AGE || (l->n++ && !ctl_when_after(l->when, when, 0))) return;
  l->when = when;
  snprintf(l->name, sizeof(l->name), "%s", name);
}

static void status_note(int64_t now, bool link) {
  static repl_status_t s[KARIDNS_FEEDS_MAX];
  static char bad[KARIDNS_FEEDS_MAX][256], ours[KARIDNS_FEEDS_MAX][256];      /* an example of the unavailable ones, and of those whose name something else has */
  static late_t late[KARIDNS_FEEDS_MAX];
  static int64_t next;
  ctl_when_t when[KARIDNS_FEEDS_MAX];
  if (link && now < next) return;
  memset(late, 0, sizeof(late));
  memset(s, 0, sizeof(s));
  memset(bad, 0, sizeof(bad));
  memset(ours, 0, sizeof(ours));
  for (size_t k = 0; k < T.n; k++) {
    const pub_zone_t *const z = &T.zone[k];
    for (unsigned i = 0; i < T.nfeeds; i++) {
      if (!(z->feeds >> i & 1)) continue;
      s[i].zones++;
      if (z->set && !(z->off >> i & 1)) {
        if (z->sec && z->old) late_note(&late[i], now, z->when, z->name);
        continue;
      }
      s[i].unavailable++;
      first_name(bad[i], z->name);
    }
  }
  for (unsigned i = 0; i < T.nfeeds; i++) {
    const pub_feed_t *const f = &T.feed[i];
    const char *const why = link ? feed_state(&T.feed[i], i, now) : "karidns-ctrl is not connected";
    repl_status_t *const o = &s[i];
    snprintf(o->view, sizeof(o->view), "%s", T.view[f->view].name);
    snprintf(o->feed, sizeof(o->feed), "%s", f->name);
    o->relay = f->relay[0] != '\0';
    o->whole = f->whole;
    bool origin;
    (void)feed_when(i, &when[i], &origin);
    for (size_t k = 0; o->relay && k < G[i].n; k++) {
      const rel_zone_t *const z = &G[i].z[k];
      char name[DNS_NAME_TEXT_SIZE];
      size_t at;
      o->zones++;
      if (z->there) {
        if (z->old && expand_wire_name_to_buffer(z->name, z->name_len, 0, &at, name, sizeof(name)) > 0) late_note(&late[i], now, z->when, name);
        continue;
      }
      o->unavailable++;
      o->refused += z->taken;
      if ((z->taken ? ours[i] : bad[i])[0] || expand_wire_name_to_buffer(z->name, z->name_len, 0, &at, name, sizeof(name)) <= 0) continue;
      first_name(z->taken ? ours[i] : bad[i], name);
    }
    if (o->relay) when[i] = G[i].have ? G[i].r.confirmed : CTL_WHEN_NEVER;      /* (also when none of its zones is here) */
    o->age = origin ? 0 : ctl_age(now, when[i]);
    if (!origin && o->age == 0) o->age = 1;
    if (why || (o->relay && o->zones && o->unavailable == o->zones)) {
      o->state = f->told && why && link ? REPL_ST_BEHIND : REPL_ST_NO_LIST;
      snprintf(o->why, sizeof(o->why), "%s", why ? why : "none of its zones is here");
    } else if (o->age > STALE_AGE) {
      o->state = REPL_ST_STALE;
      snprintf(o->why, sizeof(o->why), "%s", o->relay ? "its replicate has no upstream that confirms the zones" : "its secondary zones could not be looked at");
    } else if (o->unavailable > o->refused) {
      o->state = REPL_ST_BEHIND;
      snprintf(o->why, sizeof(o->why), "%.180s is unavailable", bad[i]);
    } else if (late[i].n) {
      const uint32_t age = ctl_age(now, late[i].when);
      char more[40] = "";
      o->state = REPL_ST_STALE;
      if (late[i].n > 1) snprintf(more, sizeof(more), " (and %zu more)", late[i].n - 1);
      if (age == CTL_AGE_NONE) snprintf(o->why, sizeof(o->why), "nobody has ever confirmed %.150s%s", late[i].name, more);
      else snprintf(o->why, sizeof(o->why), "nobody has confirmed %.140s%s for %u s", late[i].name, more, age);
    } else if (o->refused) {
      o->state = REPL_ST_REFUSED;
      snprintf(o->why, sizeof(o->why), "%.160s is another zone of this server", ours[i]);
    }
  }
  const int64_t end = dns_mono_ms();
  next = end + REPL_NEWS_MS + STATUS_SHARE * (end - now);
  pthread_mutex_lock(&Q.mu);
  memcpy(Q.s, s, T.nfeeds * sizeof(*s));
  memcpy(Q.when, when, T.nfeeds * sizeof(*when));
  Q.n = T.nfeeds;
  Q.link = link;
  pthread_mutex_unlock(&Q.mu);
}

/* ---- the zones of the database: a walk over all of them after every batch ---- */

/* The zone is no longer in these feeds */
static void zone_leaves(pub_zone_t *z, uint16_t gone) {
  if (!(z->feeds & gone)) return;
  for (unsigned k = 0; k < T.nfeeds; k++) if ((z->known & gone) >> k & 1) (void)say_gone(k, z->name);
  T.changes++;
  z->feeds &= (uint16_t)~gone;
  z->known &= (uint16_t)~gone;
  z->said &= (uint16_t)~gone;
  z->off &= (uint16_t)~gone;
  z->old_in &= (uint16_t)~gone;
  z->old_said &= (uint16_t)~gone;
}

/* the walk has come to this one */
static void walk_zone(void *ud, const char *name, int what, uint64_t key, uint64_t loc) {
  pub_view_t *const v = &T.view[W.vi];
  const bool sec = what == DBREG_FEED_SECONDARY || what == DBREG_FEED_CATALOG, there = what == 1;
  const uint16_t feeds = feeds_with(&T, W.vi, name, sec);
  pub_zone_t *z = table_find(&T, W.vi, name);
  (void)ud;
  if (what == DBREG_FEED_CATALOG && !names_add(&W.cat, &W.ncat, name)) {
    W.bad = true;
    atomic_store_explicit(&g_trouble, "out of memory", memory_order_release);
    return;
  }
  if (!feeds || (z && z->walk == v->walk)) return;
  if (z && z->conf) {                      /* it hides the one of the database */
    const uint16_t off = z->sec && !sec ? feeds & (uint16_t)~feeds_with(&T, W.vi, name, true) : 0;
    z->walk = v->walk;
    if (off & ~z->off) look_later(z);
    z->feeds |= off;
    z->off |= off;
    return;
  }
  if (!z && !(z = table_add(&T, W.vi, name, feeds))) {
    W.bad = true;
    atomic_store_explicit(&g_trouble, "out of memory", memory_order_release);
    return;
  }
  const bool same = z->sec == sec;
  z->walk = v->walk;
  zone_leaves(z, z->feeds & (uint16_t)~feeds);      /* (a primary zone that is a secondary one now) */
  if (z->feeds != feeds || !same) T.changes++;
  z->feeds = feeds;
  z->sec = sec;
  if (same && !sec && !(feeds & ~z->said) && key == z->order && there == (z->set != 0)) return;      /* (of a secondary one the key says nothing) */
  const size_t at = (size_t)(z - T.zone);
  if (at >= W.nloc) {
    uint64_t *const l = realloc(W.loc, (T.cap + 1) * sizeof(*l));
    if (l) memset(l + W.nloc, 0, (T.cap + 1 - W.nloc) * sizeof(*l));
    else free(W.loc);
    W.loc = l;
    W.nloc = l ? T.cap + 1 : 0;
  }
  if (W.loc) W.loc[at] = loc;
  look_later(z);
}

static int loc_cmp(const void *a, const void *b) {
  const uint64_t x = W.loc[*(const uint32_t *)a], y = W.loc[*(const uint32_t *)b];
  return x < y ? -1 : x > y;
}

/* The zones that are due, in the order in which they are in the store (W.loc has a place for each) */
static void due_sort(void) {
  if (T.due0 + T.ndue > T.cap + 1) {       /* (they go over the end of the ring: all of them to its beginning) */
    for (size_t i = 0, n = 0; i < T.n; i++) if (T.zone[i].due) T.due[n++] = (uint32_t)i;
    T.due0 = 0;
  }
  qsort(T.due + T.due0, T.ndue, sizeof(*T.due), loc_cmp);
}

static void walk_stop(void) {
  names_free(W.cat, W.ncat);
  free(W.loc);
  memset(&W, 0, sizeof(W));
}

/* The catalog zones that the walk has found, in place of those of the walk before.  false: no memory */
static bool names_take(pub_view_t *v) {
  char **const a = W.ncat ? malloc((v->ncat1 + W.ncat) * sizeof(*a)) : v->cat;
  if (W.ncat && !a) {
    atomic_store_explicit(&g_trouble, "out of memory", memory_order_release);
    return false;
  }
  for (size_t i = v->ncat1; i < v->ncat; i++) free(v->cat[i]);
  if (a != v->cat) {
    if (v->ncat1) memcpy(a, v->cat, v->ncat1 * sizeof(*a));
    free(v->cat);
    v->cat = a;
  }
  for (size_t i = 0; i < W.ncat; i++) a[v->ncat1 + i] = W.cat[i];
  v->ncat = v->ncat1 + W.ncat;
  W.ncat = 0;
  return true;
}

/* It has seen every zone, unless one could not be read: what it has not seen is gone */
static void walk_end(void) {
  pub_view_t *const v = &T.view[W.vi];
  const int64_t now = dns_mono_ms();
  uint64_t token;
  for (size_t i = 0; !W.bad && !L.over && i < T.n; i++) {
    pub_zone_t *const z = &T.zone[i];
    if (z->view != W.vi || !z->feeds || z->walk == v->walk || (z->conf && !z->off)) continue;
    zone_leaves(z, z->conf ? z->off : 0xffff);      /* (with conf: it hides nothing of the database any more) */
    if (z->conf) continue;
    z->order = z->set = 0;
    z->walk = 0;                           /* (else it would count as seen when the numbers come round to this one) */
  }
  if (!v->walked) {                        /* (a walk for names that were lost: what it found has its turn, and the set does not wait for it) */
    if (W.nloc >= T.n) due_sort();
    T.must = T.ndue;
  }
  if (!W.bad && !names_take(v)) W.bad = true;
  v->next = now + WALK_SHARE * (now - W.t0);
  v->walked = !W.bad && !repl_set_state(v->name, &token) && token == v->token;
  const bool bad = W.bad;
  walk_stop();
  W.bad = bad;                             /* (for the reason: until the next one begins) */
}

/* A piece of a walk, when one is due.  false: none is */
static bool walk_step(int64_t now) {
  if (!W.on) {
    unsigned vi = 0;
    uint64_t token;
    while (vi < T.nviews && !(T.view[vi].db && (!T.view[vi].walked || T.view[vi].again) && now >= T.view[vi].next)) vi++;
    if (vi == T.nviews || repl_set_state(T.view[vi].name, &token)) return false;
    pub_view_t *const v = &T.view[vi];
    walk_stop();
    W.on = true;
    W.vi = vi;
    W.t0 = now;
    v->again = false;
    if (v->token != token) v->walked = false;
    v->token = token;
    if (++v->walk == 0) v->walk = 1;
  }
  const int r = g_db->walk(&W.cur, T.view[W.vi].name, walk_zone, NULL);
  if (r < 0) W.bad = true;                 /* (it goes on behind that record) */
  if (r == 0) walk_end();
  return true;
}

/* ---- the thread ---- */

static void news_read(void) {
  pthread_mutex_lock(&M.mu);
  const uint8_t *const b = M.news[M.cur];
  const size_t len = M.len;
  const bool lost = M.lost;
  M.cur ^= 1;
  M.len = 0;
  M.lost = false;
  pthread_mutex_unlock(&M.mu);
  /* there was no room for the names: a zone of the configuration is looked at, and of the database a walk finds those that have changed, which is much less than a look at each */
  for (size_t i = 0; lost && i < T.n; i++) if (T.zone[i].conf) look_later(&T.zone[i]);
  for (unsigned i = 0; lost && i < T.nviews; i++) T.view[i].again = T.view[i].db;
  for (size_t at = 0; at < len;) {
    char view[256], name[256];
    const size_t vn = b[at], n = b[at + 1 + vn];
    memcpy(view, b + at + 1, vn);
    view[vn] = '\0';
    for (size_t k = 0; k < n; k++) name[k] = lower((char)b[at + 2 + vn + k]);
    name[n] = '\0';
    at += 2 + vn + n;
    const int vi = view_index(&T, view);
    if (vi < 0) continue;
    relays_news((unsigned)vi, name);
    pub_zone_t *const z = table_find(&T, (unsigned)vi, name);
    if (z && z->feeds) {
      look_later(z);
    } else if (T.view[vi].db && T.view[vi].token && feeds_with(&T, (unsigned)vi, name, false)) {      /* a new zone of the database.  (Token 0: the view is walked over again anyway) */
      uint64_t key;
      zone_ext_shared_t *sh = NULL;
      const int r = g_db->one(view, name, &key, &sh);
      if (r >= 0 && feeds_with(&T, (unsigned)vi, name, r > 1)) T.view[vi].token = 0, T.view[vi].walked = false;
      if (sh) zone_ext_shared_unref(sh);
    }
  }
}

/* A secondary zone that expires, or that a refresh finds as it was, or does not reach its primary, is published by nobody: this looks for them, a part of the zones each time */
static void secondaries_look(void) {
  static size_t at;
  size_t left = T.n / 32 > SECONDARY_LOOK ? T.n / 32 : SECONDARY_LOOK;      /* (the feeds are as old as the last look at each: however many there are, half a minute) */
  if (!atomic_load_explicit(&g_published_secondaries, memory_order_relaxed)) return;
  rcu_aux_read_lock();
  server_config_t *const cfg = acquire_config_snapshot();
  zone_db_snapshot_t *const snap = acquire_zone_snapshot();
  for (size_t i = 0; i < T.n && left > 0; i++) {
    if (at >= T.n) at = 0;
    pub_zone_t *const z = &T.zone[at++];
    if (!z->sec || !z->feeds) continue;
    left--;
    zone_db_entry_t *const e = snapshot_get_zone_in_view(snap, T.view[z->view].name, z->name);
    if (z->due || !e || !e->is_secondary || pthread_mutex_trylock(&e->writer_lock) != 0) {      /* (another version is being installed: its times are not true yet; or it is one that nobody has heard of) */
      age_unseen(z);
      continue;
    }
    ctl_when_t when;
    const bool old = zone_old(e, dns_mono_ms(), &when), over = zone_expiry_state(cfg, e) == ZX_EXPIRED;
    pthread_mutex_unlock(&e->writer_lock);
    if (over != z->expired) look_later(z);
    else if (z->set && atomic_load_explicit(&e->publish_order, memory_order_seq_cst) != z->order) look_later(z), age_unseen(z);
    else age_note(z, old, when);
  }
  rcu_aux_read_unlock();
}

/* A new table takes the place of the old one: karidns-ctrl hears of the feeds and of the zones that have gone, and every zone is looked at.  false: not now */
static bool table_renew(void) {
  pub_table_t t;
  uint16_t same = 0;                       /* the feeds that karidns-ctrl knows under this number, and that are still the same ones */
  rcu_aux_read_lock();
  const server_config_t *const cfg = acquire_config_snapshot();
  const bool ok = cfg && table_make(&t, cfg);      /* (makes a list of the names of catalogs: a few) */
  rcu_aux_read_unlock();
  if (!ok) {
    if (cfg) table_free(&t);
    atomic_store_explicit(&g_trouble, "out of memory", memory_order_release);
    return false;
  }
  for (unsigned i = 0; !L.fresh && i < t.nfeeds && i < T.nfeeds; i++) {
    if (strcmp(t.feed[i].name, T.feed[i].name) != 0 || t.feed[i].def != T.feed[i].def) continue;
    same |= (uint16_t)(1u << i);
    t.feed[i].owed = T.feed[i].owed || t.feed[i].peers != T.feed[i].peers;
    t.feed[i].aged = T.feed[i].aged;
    t.feed[i].age = T.feed[i].age;
  }
  for (unsigned i = 0; i < KARIDNS_FEEDS_MAX; i++) {
    if (L.fresh ? i < T.nfeeds && i < t.nfeeds && t.feed[i].def == T.feed[i].def : same >> i & 1) {
      if (L.fresh) for (size_t k = 0; k < G[i].n; k++) G[i].z[k].said = G[i].z[k].old_in = G[i].z[k].old_said = false;
      if (L.fresh) G[i].whole = 0;
      for (size_t k = 0; k < G[i].n; k++) relay_due(i, &G[i].z[k]);
    } else {
      relay_free(i);
    }
  }
  diffs_free((uint16_t)~same);
  pub_table_t old = T;
  T = t;
  walk_stop();
  bool up = put(T.said, T.nsaid);
  for (size_t i = 0; i < old.n; i++) {
    const pub_zone_t *const o = &old.zone[i];
    const int vi = view_index(&T, old.view[o->view].name);
    pub_zone_t *z = vi < 0 ? NULL : table_find(&T, (unsigned)vi, o->name);
    if (!z && vi >= 0 && T.view[vi].db && o->feeds) {      /* it can be one of the database, until a walk says that it is not */
      const uint16_t feeds = feeds_with(&T, (unsigned)vi, o->name, o->sec);
      z = feeds ? table_add(&T, (unsigned)vi, o->name, feeds) : NULL;
      if (z) z->sec = o->sec;
      if (feeds && !z) {                   /* no memory: karidns-ctrl would not hear that the zone goes.  It starts again, and hears everything */
        link_over(NULL);
        up = false;
      }
    }
    const uint16_t known = o->known & same, gone = known & (uint16_t)~(z ? z->feeds : 0);
    for (unsigned k = 0; up && k < T.nfeeds; k++) if (gone >> k & 1) up = say_gone(k, o->name);
    if (!z) continue;
    z->order = o->order;
    z->set = o->set;
    z->known = known & z->feeds;
    z->said = o->said & z->known;
    z->old = o->old;
    z->when = o->when;
    z->old_in = o->old_in & z->known;
    z->old_said = o->old_said & z->known;
  }
  table_free(&old);
  L.fresh = false;
  for (size_t i = 0; i < T.n; i++) look_later(&T.zone[i]);
  T.must = T.ndue;
  return up;                               /* (false: the connection is over, and the next one hears everything again) */
}

/* true: the pipes of a karidns-ctrl are there */
static bool link_take(void) {
  struct timespec ts;
  pthread_mutex_lock(&M.mu);
  if (M.in < 0) {
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec++;
    (void)pthread_cond_timedwait(&M.cv, &M.mu, &ts);
  }
  const int in = M.in, out = M.out;
  M.in = M.out = -1;
  pthread_mutex_unlock(&M.mu);
  if (in < 0) return false;
  uint8_t b[CTL_KCR_HDR + 4];
  L.in = in;
  L.out = out;
  L.fresh = true;
  return put(b, ctl_kcr_put_hello(b));
}

/* One thing: a zone that is wanted, a zone that has to be looked at, or a wait */
static void step(int64_t *news) {
  uint64_t gen = 0;
  const int64_t now = dns_mono_ms();
  atomic_store_explicit(&g_trouble, NULL, memory_order_release);
  rcu_aux_read_lock();
  const server_config_t *const cfg = acquire_config_snapshot();
  if (!server_state(cfg, acquire_zone_snapshot())) gen = cfg->generation;
  rcu_aux_read_unlock();
  bool on = gen && ((T.gen == gen && !L.fresh) || table_renew());
  const bool tick = now >= *news;
  if (on && tick) {
    const uint64_t rebuilt = atomic_load_explicit(&g_zone_db_rebuild_gen, memory_order_acquire);
    news_read();
    secondaries_look();
    relays_tick();
    const int64_t read = dns_mono_ms();
    *news = read + REPL_NEWS_MS + WALK_SHARE * (read - now);      /* (names that no table has cost a look into the store each: however many come, most of the time is for the zones that are due) */
    for (size_t i = 0; rebuilt != T.rebuilt && i < T.n; i++) if (!T.zone[i].conf) look_later(&T.zone[i]);
    if (rebuilt != T.rebuilt) T.must = T.ndue;
    T.rebuilt = rebuilt;
  }
  if (on && L.want) {
    on = want_serve();
  } else if (on && (walk_step(now) || relays_step())) {
    on = true;
  } else if (on && T.ndue) {
    pub_zone_t *const z = look_next();
    on = zone_look(z);
    if (!on) {
      look_later(z);
      T.must = T.ndue;
    }
  } else {
    on = false;
  }
  if (L.over) return;
  rest();
  if (T.ndue == 0 || !on || tick) sets_look();
  if (tick) status_note(dns_mono_ms(), true);
  if (!on && !L.over && !L.want) link_wait(REPL_NEWS_MS, false);
  else if (!on && !L.over) link_wait(REPL_NEWS_MS / 10, false);
}

static void *repl_thread(void *arg) {
  int64_t news = 0;
  (void)arg;
  dns_thread_name("kd-repl");
  rcu_aux_thread_pin();
  while (!TEST_THREADS_STOPPING()) {
    if (!atomic_load_explicit(&g_privilege_drop_complete, memory_order_acquire)) {
      usleep(10000);
      continue;
    }
    keep_sweep(L.in < 0 ? INT64_MAX : 0);
    if (L.in < 0 && !link_take()) continue;
    g_worked = dns_mono_ms();
    while (!L.over && !TEST_THREADS_STOPPING()) step(&news);
    link_close();
    diffs_free(0xffff);
    status_note(dns_mono_ms(), false);
  }
  walk_stop();
  for (unsigned i = 0; i < KARIDNS_FEEDS_MAX; i++) relay_free(i);
  table_free(&T);
  keep_sweep(INT64_MAX);
  rcu_aux_thread_unpin();
  return NULL;
}

void repl_pub_config(void) {
  const server_config_t *const cfg = acquire_config_snapshot();
  bool feeds = false;
  for (const view_config_t *v = cfg ? cfg->views : NULL; v; v = v->next) feeds = feeds || v->feeds;
  if (g_started || !feeds) return;
  pthread_t t;
  for (int i = 0; i < 2; i++) if (!M.news[i]) M.news[i] = malloc(NEWS_SIZE);
  const bool room = M.news[0] && M.news[1];
  if (room) zone_published_hook(published), zone_replaced_hook(replaced);      /* (before the thread makes its first table: nothing gets lost between the two) */
  if (!room || pthread_create(&t, NULL, repl_thread, NULL) != 0) {
    zone_published_hook(NULL);
    zone_replaced_hook(NULL);
    keep_sweep(INT64_MAX);
    syslog(LOG_WARNING, "[CTRL] (ctrl.feed.incomplete) the thread of the feeds cannot be started: no feed has a complete set until a reload can start it");
    return;
  }
  pthread_detach(t);
  g_started = true;
}
