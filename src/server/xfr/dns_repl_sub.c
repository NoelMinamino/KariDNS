/* dns_repl_sub.c - see dns_repl_sub.h */
#include "dns_repl_sub.h"

#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>
#include "ctl_kca.h"
#include "dns_config_parser.h"
#include "dns_cpu_rest.h"
#include "dns_epoch_rcu.h"
#include "dns_long_work.h"
#include "dns_notify.h"
#include "dns_repl_link.h"
#include "dns_repl_manifest.h"
#include "dns_server_internal.h"
#include "dns_snapshot_rcu.h"
#include "dns_thread_name.h"
#include "dns_utc_text.h"
#include "dns_utils.h"
#include "dns_wire.h"
#include "dns_xfr_store.h"
#include "dns_zone_krs_build.h"

_Static_assert(KARIDNS_REPLICATES_MAX == CTL_KCA_SUBS && KARIDNS_UPSTREAMS_MAX == CTL_KCA_UPSTREAMS && KRS_ID_LEN == CTL_KCA_ID && KRM_ID_LEN == CTL_KCA_ID && REPL_SUBS_MAX == CTL_KCA_SUBS,
               "the configuration, KRS1, KRM1 and KCA1 have the same limits");

#define WORK_MS (CPU_REST_WORK_US / 1000)  /* the thread works so long, and then rests as long as it worked; while queries come, longer (cpu_rest_times()) */
#define NOBODY CTL_KCA_SUBS                /* the place in S of the zones that no feed has: they are held over */
#define OUT_NEEDS 65536                    /* a NEED goes into the queue only below this ... */
#define OUT_ROOM (OUT_NEEDS + 16384)       /* ... and everything else always finds room: SUB, SUBS and STATE of 16 subs, and a DONE for each */
#define NEED_LEN (CTL_KCA_HDR + 12 + 2 * CTL_KCA_ID + CTL_KCA_NAME_MAX)
#define DONE_LEN (CTL_KCA_HDR + 12)
#define STATE_LEN (CTL_KCA_HDR + 12 + CTL_KCA_ID)

/* ---- what other threads leave here ---- */

static struct {
  pthread_mutex_t mu;
  pthread_cond_t cv;
  int in, out;                             /* the pipes of the newest karidns-ctrl that the thread has not taken yet; -1: none */
} M = { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, -1, -1 };
static bool g_started;                     /* the control thread's (and the start's) */
static _Atomic bool g_reloading;
static unsigned g_times = 1;               /* cpu_rest_times() */
static long_work_t g_queries;              /* for queries_watch(): whether any come */

/* What karidns-ctrl has said of the upstreams, for karictl zonestatus */
typedef struct { const char *view; char feed[CTL_NAME_LEN], up[CTL_NAME_LEN], text[CTL_KCA_TEXT_MAX + 1]; bool in_use; } link_said_t;
static struct {
  pthread_mutex_t mu;
  link_said_t l[CTL_KCA_SUBS];             /* in the places of S; view NULL: nothing */
} UP = { .mu = PTHREAD_MUTEX_INITIALIZER };

/* What karictl replstatus says of the feeds: the thread writes it down once a second */
static struct {
  pthread_mutex_t mu;
  size_t n;
  repl_status_t s[CTL_KCA_SUBS];           /* in the order of the configuration */
} ST = { .mu = PTHREAD_MUTEX_INITIALIZER };
_Static_assert(REPL_STATUS_MAX == CTL_KCA_SUBS, "every feed has room in the status");

size_t repl_sub_status(repl_status_t out[REPL_STATUS_MAX]) {
  pthread_mutex_lock(&ST.mu);
  const size_t n = ST.n;
  memcpy(out, ST.s, n * sizeof(*out));
  pthread_mutex_unlock(&ST.mu);
  return n;
}

/* Does the list of its feed name the zone without a version? */
static bool zone_away(const zone_db_entry_t *e, const char *view, const char *feed) {
  uint8_t w[CTL_KCA_NAME_MAX];
  repl_relay_t r;
  krm_entry_t m;
  if (!repl_relay_get(view, feed, &r)) return false;
  const long n = write_uncompressed_name_ext(w, 0, sizeof(w), e->domain, true);
  const bool away = n > 0 && repl_manifest_find(r.manifest, w, (size_t)n, &m) == 1 && m.state == KRM_UNAVAILABLE;
  repl_relay_drop(&r);
  return away;
}

size_t repl_sub_zonestatus(const zone_db_entry_t *e, char *out, size_t cap) {
  const char *const feed = atomic_load_explicit(&zone_xr(e)->replica_feed, memory_order_acquire), *const view = zone_vname(e);
  link_said_t l = { 0 };
  pthread_mutex_lock(&UP.mu);
  for (int i = 0; feed && i < CTL_KCA_SUBS; i++) if (UP.l[i].view && strcasecmp(UP.l[i].view, view) == 0 && strcasecmp(UP.l[i].feed, feed) == 0) l = UP.l[i];
  pthread_mutex_unlock(&UP.mu);
  int n;
  if (!feed) n = snprintf(out, cap, "Feed: none, it was a zone of karidns.conf\n");
  else if (!l.view) n = snprintf(out, cap, "Feed: '%s'\n", feed);
  else if (l.in_use) n = snprintf(out, cap, "Feed: '%s', from upstream '%s'%s%s\n", feed, l.up, strcmp(l.text, "in use") == 0 ? "" : "; ", strcmp(l.text, "in use") == 0 ? "" : l.text);
  else n = snprintf(out, cap, "Feed: '%s', nothing comes from upstream '%s' now: %s\n", feed, l.up, l.text);
  if (feed && zone_away(e, view, feed) && n > 0 && (size_t)n < cap)
    n += snprintf(out + n, cap - (size_t)n, "Upstream: it names the zone and has no version of it now, so nobody confirms this one\n");
  if (dbreg_own_zone(view, e->domain, false) == DBREG_OWN_KNOWN && n > 0 && (size_t)n < cap)
    n += snprintf(out + n, cap - (size_t)n, "Database: it has a zone of this name too, and no version yet that can be served\n");
  return n < 0 ? 0 : (size_t)n < cap ? (size_t)n : cap - 1;
}

/* What kd-repl may see of the feeds, for a relay */
typedef struct { const char *view; char feed[CTL_NAME_LEN]; repl_manifest_t *now; uint64_t state; ctl_when_t confirmed; } shown_t;
static struct {
  pthread_mutex_t mu;                      /* nobody works while it is held */
  shown_t s[CTL_KCA_SUBS];                 /* in the places of S; now NULL: nothing */
} R = { .mu = PTHREAD_MUTEX_INITIALIZER };

bool repl_relay_get(const char *view, const char *feed, repl_relay_t *out) {
  memset(out, 0, sizeof(*out));
  pthread_mutex_lock(&R.mu);
  for (int i = 0; i < CTL_KCA_SUBS; i++) {
    const shown_t *const s = &R.s[i];
    if (!s->now || strcasecmp(s->view, view) != 0 || strcasecmp(s->feed, feed) != 0) continue;
    *out = (repl_relay_t){ .manifest = repl_manifest_ref(s->now), .state = s->state, .confirmed = s->confirmed };
    break;
  }
  pthread_mutex_unlock(&R.mu);
  return out->manifest != NULL;
}
void repl_relay_drop(repl_relay_t *r) {
  repl_manifest_free((repl_manifest_t *)(uintptr_t)r->manifest);
  memset(r, 0, sizeof(*r));
}
static void ends_close(int in, int out) {
  if (in >= 0) close(in);
  if (out >= 0) close(out);
}

void repl_sub_feed(int in, int out) {
  pthread_mutex_lock(&M.mu);
  const int old_in = M.in, old_out = M.out;
  M.in = in;
  M.out = out;
  pthread_cond_signal(&M.cv);
  pthread_mutex_unlock(&M.mu);
  ends_close(old_in, old_out);
}

void repl_sub_reload(bool on) { atomic_store_explicit(&g_reloading, on, memory_order_release); }

void repl_sub_prepare(void) {
  g_times = cpu_rest_times();
  queries_watch(&g_queries);
}

/* ---- the zones and the feeds.  Of the thread, as everything below ---- */

/* What is known of the entry that is served for a zone, and of its version.  It is true of that entry only: know() gives nothing of it for another one, and know_put() is the one place that writes it */
typedef struct {
  uint64_t of;                             /* zone_db_entry_t.id; 0: none */
  ctl_when_t when;                         /* when its version was last known to be the present one where the zone begins.  The times in the entry are made of it (entry_when()) */
  uint32_t mark;                           /* the TIMES that has named the zone last, 0: none has: marked() */
  uint32_t copy_ok;                        /* not stored: when the version of the copy was the confirmed one for the last time */
  bool known;                              /* `held` is the content id of its version */
  bool ok;                                 /* ... and what the manifest in force of the owner says */
  bool stored;                             /* the stored copy has the version that is served */
  bool big;                                /* this version is too large for a store */
  bool unread;                             /* no memory for the stored copy at the start: it is tried again */
  uint8_t held[KRS_ID_LEN];
} know_t;

enum { WAIT_NOT = 0, WAIT_DUE, WAIT_LATER };
typedef struct zone {
  struct zone *hnext;                      /* of the same slot of Z */
  struct zone *prev, *next;                /* of the same owner */
  struct zone *wnext;                      /* of the same list of zones that wait */
  const char *view;                        /* interned (zone_view_name()): compared as a pointer */
  uint64_t refused;                        /* the first octets of the id that a rule of this server refused, and the configuration that had this rule */
  uint64_t refused_gen;
  uint64_t whole;                          /* the first octets of the needed id that no difference has led to: its next need names no version, so that the whole zone comes.  0: none */
  int64_t at;                              /* it waits until then */
  uint64_t over;                           /* held over: since then (moment()) */
  uint32_t hash;
  uint32_t need;                           /* the number of the need that is open; 0: none.  Until it has ended nothing is asked for this name */
  uint16_t bucket;                         /* of a manifest, where the name belongs */
  uint8_t owner;                           /* its place in S */
  uint8_t to;                              /* view_look(): the place that has it next */
  uint8_t wait, tries;
  bool away;                               /* the manifest in force of its owner names it without a version */
  bool hashed;                             /* it is in the slots of Z */
  bool dead;                               /* it is not served any more, and only here because it waits or because of its need */
  const know_t k;                          /* (const: the compiler lets nothing but know_put() write it) */
  char name[];                             /* absolute, lower case */
} zone_t;

static struct {
  zone_t **slot;
  size_t slots, n, live;                   /* n: in the slots; live: that are served */
} Z;

typedef struct {
  uint8_t object;
  uint16_t bucket;
  zone_t *z;
  bool has;                                /* it has named the version that is held: a difference may come */
  uint8_t id[CTL_KCA_ID];
} need_t;

/* What a walk over the zones of a feed has found, for its status.  Not made again before something of it can be another one (turn), nor before 20 times as long as it took */
typedef struct {
  uint64_t turn, nobody;                   /* sub_t.turn of the feed, and of those that are held over, that it is of */
  ctl_when_t shown;                        /* ... and sub_t.shown: the zones have other times with every FRESH */
  ctl_when_t oldest;                       /* of the zones that have the version of the manifest, the one that was confirmed longest ago */
  int64_t at;                              /* the next one is not before then */
  size_t missing, ruled, away, held;       /* ruled: of the missing ones, those that a rule of this server refuses */
  time_t expires, away_expires;            /* the first one of all, and of those that are away; 0: none does */
  char late[256];                          /* its name; empty: there is none */
  char first[256], miss[256], gone[256];   /* the names of the first one that expires, of one that is missing (one that a rule refuses, when there is one), and of the first of those that are away */
} walk_t;
#define WALK_AGAIN UINT64_MAX              /* walk_t.turn: something is another one that `turn` does not say */

#define TIME_FIX 4                         /* an entry of TIMES: the name, and its age */
/* What karidns-ctrl sends of a sub at the moment */
typedef struct {
  bool open;
  uint8_t object;
  uint64_t token;
  int need;                                /* its place in the needs; -1: nobody asked for it */
  uint8_t id[CTL_KCA_ID];
  int64_t began;                           /* TIMES: the ages count from then */
  uint32_t mark;                           /* ... and its number, which its zones get.  Of the object, not of the sub or of all: lists of several feeds are on their way at the same time */
  ctl_when_t when;                         /* a zone: of this version; and whether it is in the list of the last TIMES */
  bool listed;
  bool diff;                               /* the zone comes as a difference from the version that is held */
  uint8_t *b;                              /* a root, a bucket, changes, or a difference */
  size_t len, cap;
  krs_build_t *zone;
  uint8_t entry[CTL_KCA_NAME_MAX + TIME_FIX], last[CTL_KCA_NAME_MAX];      /* TIMES: the entry that has not come to its end, and the name before it */
  uint16_t nentry, nlast;
} object_t;

typedef struct {
  uint32_t num;                            /* 0: the place is free */
  const char *view;
  char feed[CTL_NAME_LEN];
  uint8_t say[CTL_KCA_SUB_MAX];            /* its SUB frame */
  size_t nsay;
  char up[CTL_KCA_UPSTREAMS][CTL_NAME_LEN];      /* the profiles of its upstreams */
  int nup;
  repl_manifest_t *now;                    /* in force; NULL: there was none since the start */
  repl_pending_t *pend;                    /* its buckets are being fetched ... */
  int64_t pend_since, pend_at;             /* ... since then (0: nothing is; what was given up for lack of room is still waited for); and the last one came then, or the root */
  repl_manifest_t *cand;                   /* whole, and not in force yet */
  int64_t applied, apply_at;
  unsigned apply_tries;
  bool state;                              /* a STATE has to be said ... */
  int64_t state_at;                        /* ... and once more then, so that a root comes again; 0: no */
  unsigned state_tries;
  int64_t bucket_at;                       /* no bucket is asked for before then */
  unsigned bucket_tries;
  bool fresh;                              /* a FRESH has said that the manifest in force is the present one, and its zones do not know yet */
  uint64_t spoke;                          /* the last time when the feed has said which zones it has, by a FRESH or by a manifest that came into force (moment()) */
  ctl_when_t when;                         /* when the zones of the manifest in force were last known to be the present ones.  Until its first FRESH: the time of what was here before, because a newer one
                                            * takes the place of an older one only */
  ctl_when_t comes, reach;                 /* when the manifest that is under way was last known to be the present one, and the latest one of those that came into force: only to compare others with (STATE) */
  bool heard;                              /* ... the manifest in force has had a FRESH */
  bool unsaid;                             /* ... and none of it is in `said` yet */
  uint32_t marks;                          /* zones with this mark or a later one are named by the last TIMES: they are older than the feed, and FRESH goes past them */
  bool listed;                             /* the last TIMES has named some */
  ctl_when_t shown;                        /* the last one that relay_show() has shown: not `when` before every zone has it, or for that moment all of them would be older than their feed */
  uint64_t turn;                           /* repl_relay_t.state (moment()): the last time when a zone, or its time against that of the others, became another one */
  time_t said;                             /* `when` by the clock of the wall: the time in the stored record of the feed.  0: no FRESH has come since the start */
  time_t pass_said, written;               /* when the pass began; what the record has */
  xfr_repl_list_t list;                    /* of the manifest in force, or of the one before the start: the record has it as soon as that is in force, before any of its zones is stored */
  char hurdle[120];                        /* why the upstream could not confirm anything the last time: what it has given could not be used.  Empty: it could */
  bool stuck;                              /* ... and that was a newer list */
  size_t clash, odd;                       /* names of it that something else has here, and that no zone can have here */
  char clash_is[300];                      /* the first of them, and what has it */
  walk_t walk;
  zone_t *zones;
  size_t nzones;
  zone_t *due, **due_end, *later;
  uint32_t need[CTL_KCA_NEEDS];            /* the numbers; 0: free */
  need_t what[CTL_KCA_NEEDS];
  unsigned nneeds;
  uint32_t bucket_need[KRM_BUCKETS];
  object_t o;
} sub_t;

static sub_t S[CTL_KCA_SUBS + 1];
static struct {
  uint64_t gen;                            /* the configuration that the subs are from; 0: none */
  unsigned n;
  uint8_t order[CTL_KCA_SUBS];             /* their places, as the configuration has them */
  uint32_t last;                           /* the last number that was given to one */
  uint32_t need;                           /* the same for the needs */
  uint64_t moment;                         /* moment() */
  uint32_t marks;                          /* the last number that a TIMES of any sub was given */
  int64_t wall;                            /* how far the clock of the wall is from the monotonic one, in ms */
  bool full;                               /* names that a manifest in force lists have found no room */
  bool look;                               /* every view has to be looked at ... */
  int64_t look_at;                         /* ... but not before then */
  unsigned look_tries;
  int64_t start;
  bool old;                                /* REPL_YOUNG_MS are over */
  uint64_t first_gen;                      /* the first configuration that the thread has seen */
  bool tried;                              /* the restore has tried every stored copy */
  bool ready;                              /* the zones that were here before this thread are in Z, and their ids are known: a manifest can come into force */
  bool adopt;                              /* there can be zones that are not in Z yet */
  size_t ids;                              /* the next slot of Z whose ids are computed */
  size_t unread;                           /* so many zones have it */
  int64_t unread_at;
  unsigned unread_tries;
} T;

/* The pass that makes the stored copies what they have to be: P */
typedef struct { const char *view; bool used; char feed[CTL_NAME_LEN]; } subrec_t;
typedef struct { const char *view; char *name; } left_t;
static struct {
  bool on, want;                           /* it runs; it is asked for ... */
  int64_t since;                           /* ... since then */
  bool ok;                                 /* every copy could be written until now */
  size_t slot, slots;
  int64_t at;                              /* the next one */
  subrec_t *sub;                           /* the records of feeds that the store has */
  size_t nsub;
  left_t *left;                            /* copies that could not be deleted */
  size_t nleft;
} P;

static struct {
  int in, out;                             /* -1: no connection */
  bool over, greeted;
  bool say;                                /* SUB and SUBS have to be said */
  size_t ilen, olen;
  int64_t empty;                           /* the last moment when there was nothing to read: what is read after that was said after it.  An age that has waited in the pipe counts from here */
} L = { .in = -1, .out = -1 };
static uint8_t g_ib[CTL_KCA_MAX * 2], g_ob[OUT_ROOM];      /* (not in L, which has initial values: they would be in the file) */

static int64_t g_worked;                   /* the thread works since then, without the time that it has waited */

/* At most half of a CPU, less when queries need it */
static void rest(void) {
  int64_t ms = dns_mono_ms() - g_worked;
  if (ms < WORK_MS) return;
  if (g_queries.give_way && g_queries.give_way(&g_queries)) ms *= g_times;
  usleep((useconds_t)(ms < 1000 ? ms : 1000) * 1000);
  g_worked = dns_mono_ms();
}

static int64_t again(unsigned *tries) {
  const unsigned t = *tries;
  if (*tries < 16) (*tries)++;
  const int64_t ms = (int64_t)REPL_SUB_AGAIN_MS << t;
  return dns_mono_ms() + (ms < REPL_SUB_AGAIN_MAX_MS ? ms : REPL_SUB_AGAIN_MAX_MS);
}

/* ---- the log: one line for each kind, with their number and the first one as an example ---- */

enum { N_GONE, N_WRONG, N_REFUSED, N_SERIAL, N_CLASH, N_MANY, N_MEMORY, N_DOWN, N_UP, N_AWAY, NOTES };
static struct {
  uint64_t n;
  int64_t said;
  char example[DNS_NAME_TEXT_SIZE + 400];
} g_note[NOTES];

__attribute__((format(printf, 3, 4))) static void note(int kind, uint64_t n, const char *fmt, ...) {
  if (g_note[kind].n == 0) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_note[kind].example, sizeof(g_note[kind].example), fmt, ap);
    va_end(ap);
  }
  g_note[kind].n += n;
}

static void note_say(int kind, unsigned long long n, const char *example) {
  switch (kind) {
    case N_GONE: syslog(LOG_NOTICE, "[CTRL] zones that came from other servers are not served any more: %llu, for example %s", n, example); break;
    case N_UP: syslog(LOG_NOTICE, "[CTRL] feeds of other servers have an upstream in use: %llu, for example %s", n, example); break;
    case N_DOWN: syslog(LOG_WARNING, "[CTRL] (ctrl.feed.down) nothing comes from upstreams of feeds of other servers; the zones stay until they expire: %llu, for example %s", n, example); break;
    case N_WRONG: syslog(LOG_WARNING, "[CTRL] (ctrl.feed.wrong) what came for feeds of other servers is not what its id says; it is asked for again: %llu, for example %s", n, example); break;
    case N_REFUSED:
      syslog(LOG_WARNING, "[CTRL] (ctrl.feed.refused) zones of other servers are refused by a rule of this server, and keep the version that they have: %llu, for example %s", n, example);
      break;
    case N_CLASH: syslog(LOG_WARNING, "[CTRL] (ctrl.feed.refused) zones of feeds of other servers are not taken, because something else has the name here: %llu, for example %s", n, example); break;
    case N_SERIAL:
      syslog(LOG_WARNING, "[CTRL] (ctrl.feed.serial) zones of other servers changed without a greater serial: the secondaries of this server do not see that: %llu, for example %s", n, example);
      break;
    case N_AWAY:
      syslog(LOG_WARNING, "[CTRL] (ctrl.feed.down) zones that are served from feeds of other servers have no version at the upstream any more; they stay until they expire: %llu, for example %s", n, example);
      break;
    case N_MANY:
      syslog(LOG_ERR, "[CTRL] (ctrl.feed.room) feeds of other servers stay as they are, because the server would have more than 1000000 of their zones: %llu, for example %s", n, example);
      break;
    default: syslog(LOG_ERR, "[CTRL] (ctrl.feed.room) out of memory for what feeds of other servers have; it is tried again: %llu, for example %s", n, example); break;
  }
}

static void notes_say(int64_t now) {
  for (int k = 0; k < NOTES; k++) {
    if (g_note[k].n == 0 || (g_note[k].said && now - g_note[k].said < REPL_SUB_SAY_MS)) continue;
    note_say(k, (unsigned long long)g_note[k].n, g_note[k].example);
    g_note[k].n = 0;
    g_note[k].said = now;
  }
}

/* ---- the table of the zones ---- */

static size_t name_wire(const char *name, uint8_t out[CTL_KCA_NAME_MAX]) {
  const long n = write_uncompressed_name_ext(out, 0, CTL_KCA_NAME_MAX, name, true);
  return n > 0 ? (size_t)n : 0;
}

static uint32_t zone_hash(const char *view, const char *name) {
  uint32_t h = (uint32_t)((uintptr_t)view >> 4) ^ 2166136261u;
  for (; *name; name++) h = (h ^ (uint8_t)*name) * 16777619u;
  return h ^ (h >> 15);
}

static zone_t *zone_find(const char *view, const char *name) {
  const uint32_t h = zone_hash(view, name);
  zone_t *z = Z.slots ? Z.slot[h & (Z.slots - 1)] : NULL;
  while (z && (z->hash != h || z->view != view || strcmp(z->name, name) != 0)) z = z->hnext;
  return z;
}

/* room for one more: without memory for more slots the chains get longer */
static bool slots_grow(void) {
  if (Z.n < Z.slots) return true;
  const size_t slots = Z.slots ? Z.slots * 2 : 64;
  zone_t **const s = calloc(slots, sizeof(*s));
  if (!s) return Z.slots != 0;
  for (size_t i = 0; i < Z.slots; i++) {
    for (zone_t *z = Z.slot[i], *next; z; z = next) {
      next = z->hnext;
      z->hnext = s[z->hash & (slots - 1)];
      s[z->hash & (slots - 1)] = z;
    }
  }
  free(Z.slot);
  Z.slot = s;
  Z.slots = slots;
  return true;
}

static void zone_unhash(zone_t *z) {
  zone_t **p = &Z.slot[z->hash & (Z.slots - 1)];
  while (*p != z) p = &(*p)->hnext;
  *p = z->hnext;
  z->hashed = false;
  Z.n--;
}

/* A new one that nobody has yet: dead, until zone_link().  One of this name that only waits for the end of its need is used again.  NULL: no memory */
static zone_t *zone_make(const char *view, const char *name, uint16_t bucket) {
  zone_t *z = zone_find(view, name);
  if (z) return z;
  const size_t n = strlen(name) + 1;
  if (!slots_grow() || !(z = calloc(1, sizeof(*z) + n))) return NULL;
  memcpy(z->name, name, n);
  z->view = view;
  z->bucket = bucket;
  z->owner = z->to = NOBODY;
  z->dead = true;
  z->hashed = true;
  z->hash = zone_hash(view, name);
  z->hnext = Z.slot[z->hash & (Z.slots - 1)];
  Z.slot[z->hash & (Z.slots - 1)] = z;
  Z.n++;
  return z;
}

/* A dead one goes when nothing holds it any more.  It is in the slots as long as it has a need, so that its name is not asked for a second time */
static void zone_reap(zone_t *z) {
  if (!z->dead || z->need) return;
  if (z->hashed) zone_unhash(z);
  if (z->wait == WAIT_NOT) free(z);
}

/* What came first: a clock can stand still between two things that follow each other */
static uint64_t moment(void) { return ++T.moment; }

/* What the entry itself says of the time: the restore of a copy has set it, or the zone { } whose version it holds */
static ctl_when_t entry_stored(const zone_db_entry_t *e) {
  return e ? ctl_when_stored(dns_mono_ms(), atomic_load_explicit(&e->last_successful_transfer, memory_order_acquire), time(NULL)) : CTL_WHEN_NEVER;
}
/* The entry has the time by the clock of the wall */
static void entry_confirmed(zone_db_entry_t *e, ctl_when_t when) { atomic_store_explicit(&zone_x(e)->replica_confirmed, when ? when : 1, memory_order_release); }      /* (0: not known) */
static void entry_when(zone_db_entry_t *e, ctl_when_t when) {
  atomic_store_explicit(&e->last_successful_transfer, ctl_when_wall(dns_mono_ms(), when, time(NULL)), memory_order_release);
  atomic_store_explicit(&e->expire_at, 0, memory_order_release);
  entry_confirmed(e, when);
}
/* Is it in the list of the zones that are older than their feed? */
static bool marked(const zone_t *z, const know_t *k) { return k->mark && z->owner != NOBODY && k->mark >= S[z->owner].marks; }

static know_t know(const zone_t *z, const zone_db_entry_t *e) { return e && z->k.of == e->id ? z->k : (know_t){ .of = e ? e->id : 0, .when = entry_stored(e) }; }
static void know_put(zone_t *z, know_t k) {
  sub_t *const s = &S[z->owner];
  const bool was = ctl_when_after(s->shown, z->k.when, 0), is = ctl_when_after(s->when, k.when, 0);      /* (older than the feed) */
  if (k.of != z->k.of || k.ok != z->k.ok || was != is || (is && k.when != z->k.when)) s->turn = moment();
  T.unread += (size_t)k.unread - (size_t)z->k.unread;
  memcpy((void *)(uintptr_t)&z->k, &k, sizeof(k));
}
/* Only zone_link() and zone_drop() let it be about another entry: a reload can bring one at any moment, and zones_sync() finds that by comparing the two.  What was found out about the other one here is thrown away */
static void know_set(zone_t *z, know_t k) { if (k.of == z->k.of) know_put(z, k); }
static void know_ok(zone_t *z, know_t k, bool ok) {
  k.ok = ok;
  know_set(z, k);
}

static void entry_is(zone_db_entry_t *e, uint8_t is) { atomic_store_explicit(&zone_x(e)->replica_is, is, memory_order_relaxed); }

static zone_db_entry_t *zone_entry(const zone_t *z);
static void zone_link(zone_t *z, unsigned owner) {
  sub_t *const s = &S[owner];
  z->owner = (uint8_t)owner;
  z->prev = NULL;
  z->next = s->zones;
  if (s->zones) s->zones->prev = z;
  s->zones = z;
  s->nzones++;
  s->turn = moment();
  Z.live++;
  z->dead = z->away = false;
  if (owner == NOBODY) z->over = moment();
  rcu_aux_read_lock();
  zone_db_entry_t *const e = zone_entry(z);
  know_t k = know(z, e);
  /* (its list came when the zone was not one of it, or comes now and can have gone past the name: nobody knows whether it names the zone.  FRESH goes past it until the list comes again, after a STATE) */
  const bool coming = s->o.open && s->o.object == CTL_KCA_TIMES;
  k.mark = coming ? s->o.mark : s->listed ? s->marks : 0;
  s->state = s->state || ((s->listed || coming) && s->now);
  k.ok = false;
  know_put(z, k);
  if (e) entry_is(e, s->now ? REPLICA_IS_OLD : REPLICA_IS_UNKNOWN);      /* (sub_match() follows a manifest) */
  if (e) entry_confirmed(e, k.when);       /* (of a copy of the start too: kd-repl goes by that and by sub_t.turn, and a FRESH that is later for all zones alike is no turn) */
  if (e && owner != NOBODY) replica_entry_feed(e, s->feed);
  else if (e && !atomic_load_explicit(&zone_xr(e)->replica_held, memory_order_relaxed)) replica_entry_feed(e, NULL);
  rcu_aux_read_unlock();
}

static void zone_unlink(zone_t *z) {
  sub_t *const s = &S[z->owner];
  if (z->prev) z->prev->next = z->next;
  else s->zones = z->next;
  if (z->next) z->next->prev = z->prev;
  s->nzones--;
  s->turn = moment();
  Z.live--;
  z->dead = true;
}

static void zone_drop(zone_t *z) {
  zone_unlink(z);
  know_put(z, (know_t){ 0 });
  zone_reap(z);
}

static void zone_due(zone_t *z) {
  sub_t *const s = &S[z->owner];
  if (!s->due) s->due_end = &s->due;
  z->wait = WAIT_DUE;
  z->wnext = NULL;
  *s->due_end = z;
  s->due_end = &z->wnext;
}

/* It has another content than it has to have, as far as is known: it is looked at when there is room for a need */
static void zone_want(zone_t *z) {
  if (!z->dead && !z->k.ok && !z->need && z->wait == WAIT_NOT && z->owner != NOBODY) zone_due(z);
}

/* The same after a failure: not before some time is over */
static void zone_want_later(zone_t *z) {
  unsigned tries = z->tries;
  if (z->dead || z->need || z->wait != WAIT_NOT || z->owner == NOBODY) return;
  z->at = again(&tries);
  z->tries = (uint8_t)tries;
  z->wait = WAIT_LATER;
  z->wnext = S[z->owner].later;
  S[z->owner].later = z;
}

static void later_look(sub_t *s, int64_t now) {
  zone_t *z = s->later;
  s->later = NULL;
  while (z) {
    zone_t *const next = z->wnext;
    if (z->dead || z->at <= now) {
      z->wait = WAIT_NOT;
      if (z->dead) zone_reap(z);
      else zone_want(z);
    } else {
      z->wnext = s->later;
      s->later = z;
    }
    z = next;
  }
}

/* what the manifest in force of its owner says of it */
static bool zone_listed(const zone_t *z, const sub_t *s, krm_entry_t *e) {
  uint8_t w[CTL_KCA_NAME_MAX];
  return s->now && repl_manifest_at(s->now, z->bucket, w, name_wire(z->name, w), e);
}

/* the entry that is served, within a read section */
static zone_db_entry_t *zone_entry(const zone_t *z) {
  zone_db_snapshot_t *const snap = acquire_zone_snapshot();
  view_snapshot_t *const v = snap ? snapshot_find_view(snap, z->view) : NULL;
  zone_db_entry_t *const e = v ? find_zone_exact_in_view(v, z->name) : NULL;
  return e && e->source == ZONE_SRC_REPLICA ? e : NULL;
}

/* ---- the connection ---- */

static void link_over(const char *why) {
  if (L.over) return;
  L.over = true;
  if (why) syslog(LOG_ERR, "[CTRL] (ctrl.link.broken) karidns-ctrl %s: its connection for the zones of other servers ends, and it is started again.  The zones stay", why);
}

static void out_put(size_t n) { L.olen += n; }
static uint8_t *out_tail(void) { return g_ob + L.olen; }

static void done_put(uint64_t token, uint8_t result) {
  if (L.olen + DONE_LEN > sizeof(g_ob)) return link_over("sends objects without a look at the answers");
  out_put(ctl_kca_put_done(out_tail(), token, result));
}

/* ---- needs and objects ---- */

static int need_find(const sub_t *s, uint32_t num) {
  for (int i = 0; i < CTL_KCA_NEEDS; i++) if (s->need[i] == num) return i;
  return -1;
}

/* It is said here, and it is open until it ends.  There is a free place and room in the queue */
static uint32_t need_open(sub_t *s, uint8_t object, uint16_t bucket, zone_t *z, const uint8_t *id) {
  uint8_t w[CTL_KCA_NAME_MAX];
  const int i = need_find(s, 0);
  if (++T.need == 0) T.need = 1;
  const bool has = z && z->k.known && z->whole != ctl_get64(id);
  if (z) z->whole = 0;
  s->need[i] = T.need;
  s->what[i] = (need_t){ .object = object, .bucket = bucket, .z = z, .has = has };
  memcpy(s->what[i].id, id, CTL_KCA_ID);
  s->nneeds++;
  out_put(ctl_kca_put_need(out_tail(), T.need, s->num, object, id, has ? z->k.held : NULL, z ? w : NULL, z ? name_wire(z->name, w) : 0));
  return T.need;
}

enum { AFTER_OK, AFTER_FAILURE, AFTER_NEWER };      /* what is still wanted can be asked for at once; after some time; when the upstream has said something again */
static void need_end(sub_t *s, int i, int how) {
  const need_t *const w = &s->what[i];
  s->need[i] = 0;
  s->nneeds--;
  if (w->object == CTL_KCA_BUCKET) {
    s->bucket_need[w->bucket] = 0;
    if (how == AFTER_FAILURE) s->bucket_at = again(&s->bucket_tries);
    return;
  }
  zone_t *const z = w->z;
  z->need = 0;
  if (z->dead) zone_reap(z);
  else if (how == AFTER_FAILURE) zone_want_later(z);
  else if (how == AFTER_OK) zone_want(z);
}

static void object_drop(object_t *o) {
  free(o->b);
  krs_build_free(o->zone);
  memset(o, 0, sizeof(*o));
}

/* What came cannot be used, and that is why nothing is confirmed.  newer: it is of a list that is not in force */
static void hurdle(sub_t *s, bool newer, const char *what) {
  if (s->stuck && !newer) return;
  s->stuck = newer;
  snprintf(s->hurdle, sizeof(s->hurdle), "%s", what);
}
static void hurdle_over(sub_t *s) {
  s->stuck = false;
  s->hurdle[0] = '\0';
}

static void object_end(sub_t *s, int how) {
  const int need = s->o.need;
  if (s->o.object == CTL_KCA_TIMES && how == AFTER_FAILURE) hurdle(s, false, "its list of the zones that are older could not be read to the end");
  object_drop(&s->o);
  if (need >= 0) need_end(s, need, how);
}

/* The one DONE of an object, and the end of its need */
static void object_done(sub_t *s, uint8_t result, int how) {
  done_put(s->o.token, result);
  object_end(s, how);
}

static void object_wrong(sub_t *s, const char *what, const char *why) {
  note(N_WRONG, 1, "%s of feed '%s': %s", what, s->feed, why);
  if (s->o.object != CTL_KCA_ZONE && s->o.object != CTL_KCA_TIMES) hurdle(s, true, "what came of its newest list is not what its id says");
  object_done(s, CTL_KCA_WRONG, AFTER_FAILURE);
}

static void object_no_memory(sub_t *s) {
  note(N_MEMORY, 1, "an object of feed '%s'", s->feed);
  if (s->o.object != CTL_KCA_ZONE && s->o.object != CTL_KCA_TIMES) hurdle(s, true, "no memory for its newest list");
  object_done(s, CTL_KCA_LATER, AFTER_FAILURE);
}

static const char *object_name(const sub_t *s) {
  return s->o.object == CTL_KCA_ZONE ? s->what[s->o.need].z->name : s->o.object == CTL_KCA_ROOT ? "a manifest" : s->o.object == CTL_KCA_CHANGES ? "what has changed in the manifest" :
         s->o.object == CTL_KCA_TIMES ? "the list of the zones that are older" : "a part of the manifest";
}

/* Everything that is under way for a sub */
static void sub_quiet(sub_t *s) {
  object_drop(&s->o);
  for (int i = 0; i < CTL_KCA_NEEDS && s->nneeds; i++) if (s->need[i]) need_end(s, i, AFTER_OK);
}

/* ---- the stored copies (dns_xfr_store.h says what has to be true of them) ---- */

/* held until xfr_entry_release(); NULL: it is not served */
static zone_db_entry_t *zone_entry_held(const zone_t *z) {
  rcu_aux_read_lock();
  zone_db_entry_t *const e = zone_entry(z);
  if (e) xfr_entry_hold(e);
  rcu_aux_read_unlock();
  return e;
}

/* false: what has to be true is not yet, so no feed may get a new time */
static bool copy_write(zone_t *z) {
  xfr_repl_copy_t c;
  zone_db_entry_t *const e = zone_entry_held(z);
  if (!e) return true;
  know_t k = know(z, e);
  rcu_aux_read_lock();
  const zone_version_t *const v = atomic_load_explicit(&e->rcu.active, memory_order_acquire);
  const bool data = v && v->image && v->image->n_rrs > 0, still = !k.ok || z->owner == NOBODY || marked(z, &k);
  rcu_aux_read_unlock();
  pthread_mutex_lock(&e->writer_lock);
  const bool fed = zone_xr(e)->rx_sh != NULL;      /* (the version that is served came from a feed, now or before the start) */
  pthread_mutex_unlock(&e->writer_lock);
  const bool there = xfr_store_replica_look(e, &c) && c.image;
  bool ok = true;
  if (!there && !fed) goto out;            /* (held over from a zone { }, whichever feed has it by now: a restart ends that, because its settings are in no copy) */
  if (!there || c.serial != atomic_load_explicit(&e->serial, memory_order_relaxed)) k.stored = false;      /* (the store has found it damaged, or lost it) */
  if (data && fed && !k.stored && !k.big) {
    const int r = xfr_store_replica_put(e, still);
    k.stored = r == 0;
    k.big = r == -EFBIG;
    if (r == 0) goto out;
  }
  if (!there) goto out;                    /* (no copy: nothing wrong is said of it) */
  if (!k.stored) {
    if (!c.still || !c.mine) ok = xfr_store_replica_mark(e, c.serial, k.copy_ok ? (time_t)k.copy_ok : c.last_ok, true) == 0;
  } else {                                 /* (a zone that is older than its feed has its own time, which goes on now and then; and a clock that was wrong can have left a time that is still to come) */
    const time_t t = atomic_load_explicit(&e->last_successful_transfer, memory_order_relaxed);
    if (c.still != still || !c.mine || c.last_ok > t || (still && c.last_ok + REPL_SUB_PASS_MS / 1000 < t)) ok = xfr_store_replica_mark(e, c.serial, t ? t : c.last_ok, still) == 0;
  }
out:
  know_set(z, k);
  xfr_entry_release(e);
  return ok;
}

static subrec_t *subrec_find(const char *view, const char *feed) {
  for (size_t i = 0; i < P.nsub; i++) if (P.sub[i].view == view && strcasecmp(P.sub[i].feed, feed) == 0) return &P.sub[i];
  return NULL;
}
static bool subrec_add(const char *view, const char *feed) {
  if (subrec_find(view, feed)) return true;
  subrec_t *const n = realloc(P.sub, (P.nsub + 1) * sizeof(*n));
  if (!n) return false;
  P.sub = n;
  P.sub[P.nsub] = (subrec_t){ .view = view };
  snprintf(P.sub[P.nsub].feed, sizeof(P.sub[P.nsub].feed), "%s", feed);
  P.nsub++;
  return true;
}

static bool goes(void *ud, const char *name, bool local);
/* The copy of a zone that goes, or has gone.  false: it could not be deleted, and is tried again with the next pass */
static bool copy_delete(const char *view, const char *name) { return xfr_store_replica_delete(view, name, goes, (void *)(uintptr_t)view) >= 0; }
static void zone_copy_delete(zone_t *z) {
  know_t k = z->k;
  k.stored = false;
  know_set(z, k);
  if (copy_delete(z->view, z->name)) return;
  left_t *const n = realloc(P.left, (P.nleft + 1) * sizeof(*n));
  if (n) P.left = n;
  char *const name = n ? strdup(z->name) : NULL;
  if (name) P.left[P.nleft++] = (left_t){ z->view, name };      /* (no memory: it is back after a restart, until the first manifest) */
}

/* A manifest that has just come into force has its FRESH in a moment, and its time goes into the record of the feed only when a pass begins after that: it waits a little for it.  Until the record has the time, a start says of
 * the zones that have gone with this manifest that it knows nothing so new, and an older list could bring them back */
static bool pass_due(int64_t now) {
  if (!P.want) P.since = 0;
  else if (!P.since) P.since = now;
  bool unsaid = false;
  for (unsigned i = 0; i < T.n; i++) unsaid = unsaid || S[T.order[i]].unsaid;
  return now >= P.at || (P.want && (!unsaid || now - P.since >= 2 * REPL_SUB_TICK_MS));
}

/* The record of a feed.  Never without a time, which would delete it: 1 is long ago, and the copies have times of their own */
static bool subrec_write(sub_t *s, time_t said) {
  if (!subrec_add(s->view, s->feed) || xfr_store_replica_sub(s->view, s->feed, said ? said : 1, &s->list) != 0) return false;
  s->written = said;
  return true;
}

static void pass_begin(void) {
  P.on = P.ok = true;
  P.want = false;
  P.slot = 0;
  P.slots = Z.slots;
  for (unsigned i = 0; i < T.n; i++) S[T.order[i]].pass_said = S[T.order[i]].said;
  for (size_t i = 0; i < P.nsub; i++) P.sub[i].used = false;
}

/* Every copy is what it has to be: the feeds get their time, and the records of those that nobody has any more go */
static void pass_end(void) {
  for (unsigned i = 0; P.ok && i < T.n; i++) {
    sub_t *const s = &S[T.order[i]];
    if (s->pass_said && s->pass_said != s->written) (void)subrec_write(s, s->pass_said);
    subrec_t *const r = subrec_find(s->view, s->feed);
    if (r) r->used = true;
  }
  for (size_t i = P.nsub; P.ok && i-- > 0;) if (!P.sub[i].used && xfr_store_replica_sub(P.sub[i].view, P.sub[i].feed, 0, NULL) == 0) P.sub[i] = P.sub[--P.nsub];
  size_t n = 0;
  for (size_t i = 0; i < P.nleft; i++) {
    const zone_t *const z = zone_find(P.left[i].view, P.left[i].name);
    if ((z && !z->dead) || copy_delete(P.left[i].view, P.left[i].name)) free(P.left[i].name);
    else P.left[n++] = P.left[i];
  }
  P.nleft = n;
  P.on = false;
  P.at = dns_mono_ms() + REPL_SUB_PASS_MS;
}

static void pass_some(void) {
  const int64_t t0 = dns_mono_ms();
  if (P.slots != Z.slots) P.slot = 0, P.slots = Z.slots;      /* (the zones have other places) */
  for (; P.slot < Z.slots; P.slot++) {
    if (dns_mono_ms() - t0 >= WORK_MS) return;
    for (zone_t *z = Z.slot[P.slot]; z; z = z->hnext) {
      if (z->dead) continue;
      if (!copy_write(z)) P.ok = false;
      if (z->owner != NOBODY) continue;
      rcu_aux_read_lock();
      const zone_db_entry_t *const e = zone_entry(z);
      const char *const feed = e ? atomic_load_explicit(&zone_xr(e)->replica_feed, memory_order_acquire) : NULL;
      subrec_t *const r = feed ? subrec_find(z->view, feed) : NULL;
      if (r) r->used = true;
      rcu_aux_read_unlock();
    }
  }
  pass_end();
}

/* ---- the zones that are there before their feed has said anything: copies of the start ---- */

/* The version that an entry serves, with the settings that came with it, until version_unpin(): NULL when it has no data; *sh can be NULL too */
static zone_version_t *version_pin(zone_db_entry_t *e, zone_ext_shared_t **sh) {
  *sh = NULL;
  if (!e) return NULL;
  const zone_x_t *const x = zone_x(e);
  pthread_mutex_lock(&e->writer_lock);
  if (x && x->rx_sh) *sh = zone_ext_shared_ref(x->rx_sh);
  rcu_aux_read_lock();
  zone_version_t *v = atomic_load_explicit(&e->rcu.active, memory_order_acquire);
  if (v && v->image && v->image->n_rrs > 0) atomic_fetch_add_explicit(&v->xfr_refs, 1, memory_order_acq_rel);
  else v = NULL;
  rcu_aux_read_unlock();
  pthread_mutex_unlock(&e->writer_lock);
  return v;
}
static void version_unpin(zone_version_t *v, zone_ext_shared_t *sh) {
  if (v) atomic_fetch_sub_explicit(&v->xfr_refs, 1, memory_order_acq_rel);
  zone_ext_shared_unref(sh);
}
/* ... as the content that a feed has given.  false: it did not come from one, or has no data */
static bool version_opts(const zone_t *z, const zone_version_t *v, const zone_ext_shared_t *sh, krs_image_opts_t *o) {
  *o = (krs_image_opts_t){ .apex = z->name };
  return v && sh && sh->key && xfr_rx_key_split(sh->key, sh->key_len, &o->settings, &o->settings_len) == 1;
}

/* The id of the version that a stored copy has brought: its settings are the text that came with it.  Unknown: it is fetched */
static void zone_id(zone_t *z) {
  xfr_repl_copy_t c;
  zone_ext_shared_t *sh;
  zone_db_entry_t *const e = zone_entry_held(z);
  if (!e) return;
  zone_x_t *const x = zone_x(e);
  zone_version_t *const v = version_pin(e, &sh);
  const bool copy = xfr_store_replica_look(e, &c) && c.image && c.mine, lost = x && atomic_exchange(&x->xfr_axfr_once, false);
  know_t k = know(z, e);
  k.stored = v && copy && c.serial == atomic_load_explicit(&e->serial, memory_order_relaxed);
  if (z->k.unread && v) entry_confirmed(e, k.when = entry_stored(e));      /* (the copy was read later than the others) */
  k.unread = !v && copy && !c.useless;
  sub_t *const s = &S[z->owner];
  if (copy && z->owner != NOBODY && !s->now) {      /* (the feed is as new here as the newest of its copies: they are written at once, and the time in its record is an older one after a crash, or with a full disk) */
    s->when = ctl_when_later(s->when, ctl_when_stored(dns_mono_ms(), c.last_ok, time(NULL)));
    s->state = true;
  }
  krs_image_opts_t o;
  const char *why;
  if (!lost && version_opts(z, v, sh, &o)) k.known = krs_image_id(v->image, &o, k.held, NULL, &why) == KRS_OK;
  know_set(z, k);
  version_unpin(v, sh);
  xfr_entry_release(e);
}

static bool adopt_one(const char *view, const zone_db_entry_t *e) {
  uint8_t w[CTL_KCA_NAME_MAX];
  if (zone_find(view, e->domain) && !zone_find(view, e->domain)->dead) return true;
  const int bucket = krm_bucket_of(w, name_wire(e->domain, w));
  zone_t *const z = bucket >= 0 ? zone_make(view, e->domain, (uint16_t)bucket) : NULL;
  if (!z) return false;
  const char *const feed = atomic_load_explicit(&zone_xr(e)->replica_feed, memory_order_acquire);
  unsigned p = NOBODY;
  for (unsigned i = 0; feed && i < T.n; i++) if (S[T.order[i]].view == view && strcasecmp(S[T.order[i]].feed, feed) == 0) p = T.order[i];
  zone_link(z, p);
  return true;
}

/* Every zone of a feed that is served is in Z afterwards.  false: no memory */
static bool zones_adopt(void) {
  bool ok = true;
  zone_db_snapshot_t *const snap = acquire_retained_zone_snapshot();
  for (size_t v = 0; snap && ok && v < snap->view_count; v++) {
    zdir_iter_t it;
    if (!snap->views[v].dir || !snap->views[v].dir->replicas) continue;
    const char *const view = zone_view_name(snap->views[v].name);
    zdir_iter_init(&it, &snap->views[v]);
    for (zdir_elem_t *el; ok && (el = zdir_iter_next(&it));) {
      rcu_aux_read_lock();
      const zone_db_entry_t *const e = zdir_entry(el);
      if (e && e->source == ZONE_SRC_REPLICA && view_owns_elem(el)) ok = adopt_one(view, e);
      rcu_aux_read_unlock();
    }
  }
  if (snap) release_zone_snapshot(snap);
  return ok;
}

/* What is left of the start, a little at a time */
static void start_some(void) {
  const int64_t t0 = dns_mono_ms();
  for (; T.ids < Z.slots; T.ids++) {
    if (dns_mono_ms() - t0 >= WORK_MS) return;
    for (zone_t *z = Z.slot[T.ids]; z; z = z->hnext) if (!z->dead) zone_id(z);
  }
  size_t n;
  const xfr_repl_sub_t *const r = xfr_store_replica_subs(&n);
  for (size_t i = 0; i < n; i++) {
    for (unsigned k = 0; k < T.n; k++) {
      sub_t *const s = &S[T.order[k]];
      if (xfr_view_tag(s->view) != r[i].tag) continue;
      (void)subrec_add(s->view, r[i].feed);
      if (strcasecmp(s->feed, r[i].feed) != 0 || s->nzones == 0) continue;
      s->when = ctl_when_later(s->when, ctl_when_stored(dns_mono_ms(), r[i].last_ok, time(NULL)));      /* (what is here is so old: no upstream with an older state takes its place) */
      if (!s->now) {                       /* (its manifest goes as far as that, also when its zones had not come, or some had only gone; and an upstream that still has just this one is as good as before the start) */
        s->when = ctl_when_later(s->when, ctl_when_stored(dns_mono_ms(), r[i].list.ok, time(NULL)));
        s->list = r[i].list;
        s->written = r[i].last_ok;
      }
      s->state = true;
    }
  }
  if (xfr_store_replicas_gen() != T.first_gen) xfr_store_replicas_sweep();      /* (a reload has let go zones that were never in Z) */
  T.ready = T.look = true;
}

/* The copies that found no memory */
static void unread_look(int64_t now) {
  if (!T.unread || now < T.unread_at) return;
  for (size_t i = 0; i < Z.slots; i++) {
    for (zone_t *z = Z.slot[i]; z; z = z->hnext) {
      zone_db_entry_t *const e = z->k.unread ? zone_entry_held(z) : NULL;
      if (!e) continue;
      (void)xfr_store_replica_restore(e);
      xfr_entry_release(e);
      zone_id(z);
      if (z->k.known) zone_want(z);
    }
  }
  T.unread_at = again(&T.unread_tries);
}

/* ---- a zone that has come ---- */

/* Is content with this id of use for the zone? */
static bool zone_takes(const sub_t *s, const zone_t *z, const uint8_t *id) {
  krm_entry_t e;
  if (z->dead || z->owner == NOBODY || !zone_listed(z, &S[z->owner], &e) || (z->k.known && memcmp(z->k.held, id, KRS_ID_LEN) == 0)) return false;
  return &S[z->owner] == s || (e.state == KRM_PRESENT && memcmp(e.id, id, KRS_ID_LEN) == 0);      /* (from its feed a newer one than the wanted one is taken too) */
}

/* It is of no use: when it still has to come it is asked for again, but not at once, or what lags behind would be fetched all the time */
static int zone_again(const sub_t *s, const zone_t *z) { return !z->dead && &S[z->owner] == s ? AFTER_FAILURE : AFTER_OK; }

/* NULL: it is taken over.  Else why a rule refuses it; "" is no memory, or a reload that has made the zone go */
static const char *zone_install(zone_t *z, zone_image_t *img, const char *settings, size_t len, const uint8_t *id, ctl_when_t when, uint32_t mark) {
  static char why[320];
  xfr_eff_t eff;
  zone_limits_t lim;
  zone_image_soa_t n;
  why[0] = '\0';
  rcu_aux_read_lock();
  server_config_t *const cfg = acquire_config_snapshot();
  zone_db_entry_t *const e = zone_entry(z);
  const replicate_t *const r = cfg && e ? zone_entry_replicate(cfg, e) : NULL;
  if (r) {
    xfr_entry_hold(e);
    xfr_opts_effective(cfg, r->zone, z->view, &eff);
    zone_limits_effective(cfg, r->zone, z->view, &lim);
  }
  rcu_aux_read_unlock();
  if (!r) {
    free(img);
    return why;
  }
  const uint32_t soa = zone_image_apex_soa(img);
  int rc = soa == ZONE_IMAGE_NONE || zone_image_soa(img, soa, NULL, 0, NULL, 0, &n) != 0 ? -1 : 0;
  if (rc != 0) snprintf(why, sizeof(why), "it has no SOA that can be read");
  const zone_image_policy_t pol = { z->name, n.serial, UINT64_MAX, 0, 0, 0, true, (img->flags & ZONE_IMAGE_F_TINYDNS) != 0, true };      /* (as the restore of its copy looks at it) */
  if (rc == 0) rc = zone_image_check_policy(img, img->total_size, &pol, why, sizeof(why));
  if (rc == 0) rc = zone_image_check_limits(img, &lim, why, sizeof(why));
  if (rc == -2) why[0] = '\0';
  zone_ext_shared_t *const sh = rc == 0 ? zone_rx_settings_parse_ex(settings, len, NULL, 0) : NULL;      /* (they are in the canonical form, so NULL is no memory) */
  zone_version_t *const ver = sh ? zone_version_new_ext(img, dns_alloc_size(img, img->total_size), NULL, NULL) : NULL;
  if (!ver) {
    if (sh) zone_ext_shared_unref(sh);
    free(img);
    xfr_entry_release(e);
    return why;
  }
  sh->ext.rx_allow_transfer = true;        /* (a canonical text has every condition of the primary) */
  pthread_mutex_lock(&e->writer_lock);
  zone_x_t *const x = zone_x(e);
  const rx_config_t *const before = rx_slot_get(&x->rxcfg);
  atomic_store_explicit(&e->data_follows, true, memory_order_seq_cst);      /* (until the data is there: who may transfer the zone by these settings does not get the version before) */
  zone_ext_shared_t *const old = zone_rx_settings_apply_locked(e, sh);
  if (rx_slot_get(&x->rxcfg) == before) {  /* without its settings no version is installed */
    zone_ext_shared_unref(zone_rx_settings_apply_locked(e, old));
    atomic_store_explicit(&e->data_follows, false, memory_order_release);
    pthread_mutex_unlock(&e->writer_lock);
    zone_version_free(ver);
    xfr_entry_release(e);
    return why;
  }
  zone_version_t *const cur = atomic_load_explicit(&e->rcu.active, memory_order_acquire);
  const bool first = !cur || !cur->image || cur->image->n_rrs == 0, newer = first || serial_is_newer(n.serial, atomic_load_explicit(&e->serial, memory_order_relaxed));
  uint32_t refresh, retry, expire;
  xfr_clamp_timers(&eff, n.refresh, n.retry, n.expire, &refresh, &retry, &expire);
  const know_t was = know(z, e);
  know_t k = { .of = e->id, .known = true, .when = when, .mark = mark, .copy_ok = was.stored ? (uint32_t)atomic_load_explicit(&e->last_successful_transfer, memory_order_relaxed) : was.copy_ok };
  if (!newer) {
    note(N_SERIAL, 1, "%s (view '%s'), serial %u after %u", z->name, z->view, n.serial, atomic_load_explicit(&e->serial, memory_order_relaxed));
    ixfr_history_reset(e);
  }
  atomic_store_explicit(&e->serial, n.serial, memory_order_relaxed);
  atomic_store_explicit(&e->refresh, refresh, memory_order_relaxed);
  atomic_store_explicit(&e->retry, retry, memory_order_relaxed);
  atomic_store_explicit(&e->expire, expire, memory_order_relaxed);
  entry_when(e, when);                     /* (what arrives confirms nothing: its own age has come with it) */
  e->xfr_origin = XFR_ORIGIN_XFR;
  zone_install_version(e, ver, first || !newer ? NULL : cur, false);
  atomic_store_explicit(&e->data_follows, false, memory_order_release);
  pthread_mutex_unlock(&e->writer_lock);
  zone_ext_shared_unref(old);
  atomic_store_explicit(&x->obs.last_transfer_time, (uint64_t)time(NULL), memory_order_relaxed);
  notify_request_soon(e);
  memcpy(k.held, id, KRS_ID_LEN);
  know_set(z, k);
  xfr_entry_release(e);
  return NULL;
}

/* A rule of this server refuses the zone of the object: not asked for again before the zone or the configuration is another one */
static void zone_refused(sub_t *s, const uint8_t *id, const char *why) {
  zone_t *const z = s->what[s->o.need].z;
  note(N_REFUSED, 1, "%s of feed '%s': %s", z->name, s->feed, why);
  z->refused = ctl_get64(id);
  z->refused_gen = T.gen;
  s->walk.turn = WALK_AGAIN;
  object_done(s, CTL_KCA_REFUSED, AFTER_OK);
}

/* ---- a difference (KRD1) from the version that is held ---- */

#define DIFF_MAX (1u << 20)                /* octets: a longer one is not made */

/* No difference leads to the version that is needed from the one that is held: the whole zone has to come */
static void diff_misfit(sub_t *s, uint8_t result, int how) {
  s->what[s->o.need].z->whole = ctl_get64(s->what[s->o.need].id);
  object_done(s, result, how);
}

/* Its VERSIONS, which say from which version to which one it leads: krs_diff_apply() looks only at what comes out */
static krs_rc_t diff_versions(const object_t *o, krs_item_t *v, const char **why) {
  krs_reader_t *const r = krs_reader_new(true);
  if (!r) return KRS_E_INTERNAL;
  krs_reader_feed(r, o->b, o->len);
  krs_rc_t rc = krs_reader_next(r, v);
  if (rc == KRS_OK) rc = krs_reader_next(r, v);
  *why = rc == KRS_MORE ? "it is cut off" : krs_reader_why(r);
  krs_reader_free(r);
  return rc;
}

static int diff_sink(void *ud, const uint8_t *data, size_t len) {
  if (dns_mono_ms() - g_worked >= WORK_MS) rest();
  return krs_build_add(ud, data, len) != KRS_OK;
}

/* The version that is held, with the difference, is the stream of the new one, which goes the way of a whole zone from there on.  KRS_E_SINK: the build of the zone says what is wrong */
static krs_rc_t diff_apply(const object_t *o, const zone_image_t *img, const krs_image_opts_t *opts, const char **why) {
  uint8_t id[KRS_ID_LEN];
  krs_image_t *const im = krs_image_new(img, opts);
  krs_reader_t *const r = krs_reader_new(true);
  krs_writer_t *const w = krs_writer_new(false, diff_sink, o->zone);
  krs_rc_t rc = KRS_E_INTERNAL;
  if (im && r && w) {
    krs_reader_feed(r, o->b, o->len);
    krs_src_t old = krs_image_src(im), diff = krs_reader_src(r);
    rc = krs_diff_apply(&old, &diff, w, id, why);
  }
  krs_writer_free(w);
  krs_reader_free(r);
  krs_image_free(im);
  return rc;
}

/* The difference is whole.  false: the object has ended */
static bool diff_whole(sub_t *s) {
  const object_t *const o = &s->o;
  zone_t *const z = s->what[o->need].z;
  krs_item_t v;
  const char *why = "";
  if (!zone_takes(s, z, o->id)) return object_done(s, CTL_KCA_LATER, zone_again(s, z)), false;
  krs_rc_t rc = diff_versions(o, &v, &why);
  if (rc == KRS_OK && (!z->k.known || memcmp(v.u.versions.from, z->k.held, KRS_ID_LEN) != 0)) return diff_misfit(s, CTL_KCA_MISFIT, AFTER_OK), false;
  if (rc == KRS_OK && memcmp(v.u.versions.to, o->id, KRS_ID_LEN) != 0) {
    why = "its difference leads to another version than it was given with";
    rc = KRS_E_MISMATCH;
  }
  if (rc == KRS_OK) {
    zone_ext_shared_t *sh;
    krs_image_opts_t opts;
    zone_db_entry_t *const e = zone_entry_held(z);
    zone_version_t *const have = version_pin(e && e->id == z->k.of ? e : NULL, &sh);
    const bool there = version_opts(z, have, sh, &opts);
    if (there) rc = diff_apply(o, have->image, &opts, &why);
    version_unpin(have, sh);
    if (e) xfr_entry_release(e);
    if (!there) return diff_misfit(s, CTL_KCA_MISFIT, AFTER_OK), false;      /* (a reload has let it go) */
  }
  if (rc == KRS_E_SINK) {
    rc = krs_build_add(o->zone, NULL, 0);
    why = krs_build_why(o->zone);
  }
  if (rc == KRS_OK) return true;
  if (rc == KRS_E_INTERNAL) return object_no_memory(s), false;
  if (rc == KRS_E_LIMIT) return zone_refused(s, o->id, why), false;
  note(N_WRONG, 1, "%s of feed '%s': %s", z->name, s->feed, why);
  return diff_misfit(s, CTL_KCA_WRONG, AFTER_FAILURE), false;
}

static void sub_confirm(sub_t *s);
static void zone_whole(sub_t *s) {
  object_t *const o = &s->o;
  zone_t *const z = s->what[o->need].z;
  uint8_t id[KRS_ID_LEN];
  zone_image_t *img = NULL;
  size_t len;
  krm_entry_t e;
  if (o->diff && !diff_whole(s)) return;
  const krs_rc_t rc = krs_build_finish(o->zone, id, &img);
  if (rc == KRS_E_INTERNAL) return object_no_memory(s);
  if (rc == KRS_E_LIMIT) return zone_refused(s, o->id, krs_build_why(o->zone));
  if (rc != KRS_OK) return object_wrong(s, z->name, krs_build_why(o->zone));
  if (memcmp(id, o->id, KRS_ID_LEN) != 0) {
    free(img);
    return object_wrong(s, z->name, "its content has another id than it was given with");
  }
  if (!zone_takes(s, z, id)) {             /* (it was of use when it began) */
    free(img);
    return object_done(s, CTL_KCA_LATER, zone_again(s, z));
  }
  /* (of another feed than the one that has the zone: whether the list of that one names it, the next one of its lists says) */
  sub_t *const own = &S[z->owner];
  sub_confirm(own);                        /* (what was said before the zone came is not said of it) */
  const bool named = own->o.open && own->o.object == CTL_KCA_TIMES && z->k.mark == own->o.mark;      /* (by the list that comes now) */
  const uint32_t mark = named ? z->k.mark : own == s ? (o->listed ? s->marks : 0) : own->listed ? own->marks : 0;
  const char *const text = krs_build_settings(o->zone, &len), *const why = zone_install(z, img, text, len, id, o->when, mark);
  if (why && !why[0]) return object_no_memory(s);
  if (why) return zone_refused(s, id, why);
  know_ok(z, z->k, zone_listed(z, &S[z->owner], &e) && e.state == KRM_PRESENT && memcmp(e.id, id, KRS_ID_LEN) == 0);
  z->tries = 0;
  z->refused = 0;
  zone_db_entry_t *const en = zone_entry_held(z);
  if (en) {
    entry_is(en, z->k.ok ? REPLICA_IS_ITS : REPLICA_IS_OLD);
    xfr_entry_release(en);
  }
  if (xfr_store_replicas_on()) (void)copy_write(z);      /* (at once, as a secondary does it after a transfer: a restart in the next minute has the zone.  What fails is tried again by the pass) */
  object_done(s, CTL_KCA_TAKEN, z->k.ok ? AFTER_OK : AFTER_NEWER);      /* (the manifest that names it follows) */
}

/* ---- a manifest that has come ---- */

/* A newer manifest takes the place of what was under way: p, whose buckets still have to come, or m, a whole one */
static void manifest_newer(sub_t *s, repl_pending_t *p, repl_manifest_t *m) {
  repl_pending_free(s->pend);
  repl_manifest_free(s->cand);
  s->pend = p;
  s->cand = m;
  s->comes = s->o.when;
  s->bucket_at = s->apply_at = s->state_at = 0;
  s->bucket_tries = s->apply_tries = 0;
  if (!p) s->pend_since = 0;
}

/* The feed has said which zones it has */
static void spoke(sub_t *s) {
  s->spoke = moment();
  if (S[NOBODY].nzones) T.look = true;     /* (one that is held over can have waited for this) */
}

static void root_whole(sub_t *s) {
  object_t *const o = &s->o;
  const char *why = "";
  repl_pending_t *p;
  const repl_rc_t rc = repl_pending_new(o->id, o->b, o->len, s->now, s->pend, &p, &why);
  if (rc == REPL_WRONG) return object_wrong(s, "a manifest", why);
  if (rc != REPL_OK) return object_no_memory(s);
  if (s->now && memcmp(repl_manifest_id(s->now), o->id, CTL_KCA_ID) == 0) {      /* (another upstream has the same one) */
    repl_pending_free(p);
    p = NULL;
    hurdle_over(s);
    spoke(s);
  }
  manifest_newer(s, p, NULL);
  s->pend_at = dns_mono_ms();
  if (p && !s->pend_since) s->pend_since = s->pend_at;
  object_done(s, CTL_KCA_TAKEN, AFTER_OK);
}

/* So many entries the lists may have together: those in force, and one that is as long as a list can be */
static uint64_t lists_room(void) {
  uint64_t all = REPL_SUB_ZONES_MAX;
  for (unsigned i = 0; i < T.n; i++) if (S[T.order[i]].now) all += repl_manifest_count(S[T.order[i]].now);
  return all;
}

/* What has changed since the manifest in force makes a whole one, which goes the way of every other.  When it cannot be used here, or not now, the root comes at once: DONE 3 says no more than that */
#define CHANGES_MAX (CTL_KCA_ID + 65536u)
static void changes_whole(sub_t *s) {
  const object_t *const o = &s->o;
  const char *why = "";
  repl_manifest_t *m;
  if (o->len < CTL_KCA_ID) return object_wrong(s, object_name(s), "it does not say where it starts from");
  if (!s->now || memcmp(o->b, repl_manifest_id(s->now), CTL_KCA_ID) != 0) return object_done(s, CTL_KCA_LATER, AFTER_OK);
  const repl_rc_t rc = repl_manifest_changed(s->now, o->id, o->b + CTL_KCA_ID, o->len - CTL_KCA_ID, REPL_SUB_ZONES_MAX, lists_room(), &m, &why);
  if (rc == REPL_WRONG) return object_wrong(s, object_name(s), why);
  if (rc == REPL_NO_MEMORY) return object_no_memory(s);
  if (rc != REPL_OK) return object_done(s, CTL_KCA_LATER, AFTER_OK);
  manifest_newer(s, NULL, m);
  object_done(s, CTL_KCA_TAKEN, AFTER_OK);
}

/* Is this bucket missing in the manifest that is being fetched, with this id? */
static bool bucket_missing(const sub_t *s, unsigned bucket, const uint8_t *id) {
  const uint8_t *want;
  return s->pend && repl_pending_missing(s->pend, bucket, &want) == (int)bucket && memcmp(want, id, CTL_KCA_ID) == 0;
}

/* The manifest that is being fetched is given up: its root comes again after a STATE.  What is still on its way for it is of no use when it comes */
static void pend_drop(sub_t *s) {
  repl_pending_free(s->pend);
  s->pend = NULL;
  s->state_at = again(&s->state_tries);
}

/* Beside the manifests that are in force there is room for one list as long as a list can be, which several feeds share when theirs are shorter.  When it is used up, the one that began first goes on and the others
 * wait; one for which nothing has come for a while does not count */
static repl_rc_t bucket_take(sub_t *s, unsigned bucket, const char **why) {
  const int64_t now = dns_mono_ms();
  const uint64_t all = lists_room();
  const repl_rc_t rc = repl_pending_bucket(s->pend, bucket, s->o.b, s->o.len, REPL_SUB_ZONES_MAX, all, why);
  if (rc != REPL_NO_ROOM) return rc;
  for (unsigned i = 0; i < T.n; i++) {
    const sub_t *const o = &S[T.order[i]];
    if (o != s && o->pend && o->pend_since < s->pend_since && now - o->pend_at < REPL_SUB_AGAIN_MAX_MS) return rc;
  }
  for (unsigned i = 0; i < T.n; i++) if (&S[T.order[i]] != s && S[T.order[i]].pend) pend_drop(&S[T.order[i]]);
  return repl_pending_bucket(s->pend, bucket, s->o.b, s->o.len, REPL_SUB_ZONES_MAX, all, why);
}

static void bucket_whole(sub_t *s) {
  const object_t *const o = &s->o;
  const unsigned bucket = s->what[o->need].bucket;
  const char *why = "";
  if (!bucket_missing(s, bucket, o->id)) return object_done(s, CTL_KCA_LATER, AFTER_OK);      /* (a newer root has come between its parts) */
  const repl_rc_t rc = bucket_take(s, bucket, &why);
  if (rc == REPL_WRONG) return object_wrong(s, "a part of the manifest", why);
  if (rc == REPL_NO_MEMORY) return object_no_memory(s);
  if (rc == REPL_MANY || rc == REPL_NO_ROOM) {
    if (rc == REPL_MANY) {
      note(N_MANY, 1, "'%s'", s->feed);
      s->pend_since = 0;
    }
    hurdle(s, true, rc == REPL_MANY ? "its newest list has more zones than this server may take" : "its newest list waits for room: those of other feeds are being fetched");
    pend_drop(s);
    return object_done(s, CTL_KCA_TAKEN, AFTER_OK);
  }
  s->pend_at = dns_mono_ms();
  s->bucket_tries = 0;
  object_done(s, CTL_KCA_TAKEN, AFTER_OK);
}

/* ---- the zones that are older than their feed ---- */

/* An entry that is whole: the zone is marked, and has its own time.  false: it is none, or in another order than that of KRM1 */
static bool time_take(sub_t *s) {
  object_t *const o = &s->o;
  const size_t n = o->nentry - TIME_FIX;
  const int c = o->nlast ? memcmp(o->last, o->entry, o->nlast < n ? o->nlast : n) : -1;
  char name[DNS_NAME_TEXT_SIZE];
  size_t next;
  if (c > 0 || (c == 0 && o->nlast >= n)) return false;
  if (!s->now || memcmp(repl_manifest_id(s->now), o->id, CTL_KCA_ID) != 0) return true;      /* (another manifest came into force meanwhile: times_whole()) */
  for (size_t i = 0; i < n; i++) if (o->entry[i] >= 'A' && o->entry[i] <= 'Z') return false;
  if (expand_wire_name_to_buffer(o->entry, n, 0, &next, name, sizeof(name)) <= 0) return false;
  memcpy(o->last, o->entry, o->nlast = (uint16_t)n);
  s->listed = true;
  zone_t *const z = zone_find(s->view, name);
  if (!z || z->dead || &S[z->owner] != s) return true;
  rcu_aux_read_lock();
  zone_db_entry_t *const e = zone_entry(z);
  know_t k = know(z, e);
  k.mark = o->mark;
  if (e && k.ok) {                         /* (the age is that of the version that the manifest names) */
    const ctl_when_t when = ctl_when_later(k.when, ctl_when(o->began, ctl_get32(o->entry + n)));
    if (when != k.when) entry_when(e, when);
    k.when = when;
  }
  rcu_aux_read_unlock();
  know_set(z, k);
  return true;
}

/* The list is read as it comes; nothing of it is kept but the marks */
static void times_data(sub_t *s, const uint8_t *p, size_t len) {
  object_t *const o = &s->o;
  for (size_t i = 0; i < len; i++) {
    if (o->nentry == sizeof(o->entry)) return object_wrong(s, object_name(s), "a name that is too long");
    o->entry[o->nentry++] = p[i];
    size_t at = 0;                         /* where the name ends: its labels are walked again for each octet of the entry, which are few */
    while (at < o->nentry && o->entry[at] && o->entry[at] <= 63) at += 1u + o->entry[at];
    if (at < o->nentry && o->entry[at] > 63) return object_wrong(s, object_name(s), "a name that is none");
    if (at >= o->nentry || o->nentry < at + 1 + TIME_FIX) continue;
    if (!time_take(s)) return object_wrong(s, object_name(s), "its names are not in order");
    o->nentry = 0;
  }
}

/* The list is whole: whoever is not in it is not older than the feed any more.  After one that broke off the marks of both are there, and time stands still for all of them */
static void times_whole(sub_t *s) {
  const object_t *const o = &s->o;
  if (o->nentry) return object_wrong(s, object_name(s), "it ends in the middle of a zone");
  if (!s->now || memcmp(repl_manifest_id(s->now), o->id, CTL_KCA_ID) != 0) return object_done(s, CTL_KCA_LATER, AFTER_OK);      /* (it is not that of the zones that are here now, and comes again after the STATE) */
  sub_confirm(s);                          /* (what was said beside the list before is not said of those that only that one names) */
  s->marks = o->mark;
  s->listed = o->nlast > 0;
  object_done(s, CTL_KCA_TAKEN, AFTER_OK);
}

/* ---- the frames of karidns-ctrl ---- */

/* the sub with this number.  NULL: it is gone, and its frames are skipped, or there was never one, and the connection is over */
static sub_t *sub_of(uint32_t num) {
  for (unsigned i = 0; i < T.n; i++) if (S[T.order[i]].num == num) return &S[T.order[i]];
  if (num > T.last) link_over("names a feed that there never was");
  return NULL;
}

static void frame_begin(const ctl_kca_t *f) {
  sub_t *const s = sub_of(f->sub);
  if (!s) return;
  object_t *const o = &s->o;
  if (o->open) return link_over("sends two objects of a feed at a time");
  for (unsigned i = 0; i < T.n; i++) if (S[T.order[i]].o.open && S[T.order[i]].o.token == f->token) return link_over("sends two objects with one number");
  const bool asked = f->object == CTL_KCA_BUCKET || f->object == CTL_KCA_ZONE;
  const int need = asked ? need_find(s, f->need) : -1;
  uint8_t w[CTL_KCA_NAME_MAX];
  if (asked) {
    if (need < 0) return link_over("sends what is not needed");
    const need_t *const n = &s->what[need];
    if (n->object != f->object || (n->z && (name_wire(n->z->name, w) != f->zone_len || memcmp(w, f->zone, f->zone_len) != 0))) return link_over("sends another object than the one that is needed");
  }
  *o = (object_t){ .open = true, .object = f->object, .token = f->token, .need = need };
  memcpy(o->id, f->id, CTL_KCA_ID);
  if (f->object == CTL_KCA_CHANGES && !s->now) return object_done(s, CTL_KCA_LATER, AFTER_OK);
  if (f->object == CTL_KCA_TIMES) {        /* (of another manifest than the one in force: it comes again after the STATE) */
    if (!s->now || memcmp(repl_manifest_id(s->now), f->id, CTL_KCA_ID) != 0) return object_done(s, CTL_KCA_LATER, AFTER_OK);
    o->began = L.empty;
    o->mark = ++T.marks;
  }
  o->when = ctl_when(L.empty, f->age);
  o->listed = f->listed;
  o->diff = f->kind == CTL_KCA_KRD1;
  if (f->object == CTL_KCA_BUCKET && !bucket_missing(s, s->what[need].bucket, s->what[need].id)) return object_done(s, CTL_KCA_LATER, AFTER_OK);
  if (f->object == CTL_KCA_BUCKET && memcmp(f->id, s->what[need].id, CTL_KCA_ID) != 0) return object_wrong(s, object_name(s), "it is another one than the one that is needed");
  if (f->object != CTL_KCA_ZONE) return;
  const zone_t *const z = s->what[need].z;
  if (o->diff && !s->what[need].has) return object_wrong(s, z->name, "a difference, and no version was named that it could start from");
  if (!zone_takes(s, z, f->id)) return object_done(s, CTL_KCA_LATER, zone_again(s, z));
  uint64_t records, bytes;
  rcu_aux_read_lock();
  const server_config_t *const cfg = acquire_config_snapshot();
  const replicate_t *const r = cfg_find_replicate(cfg, z->view, s->feed);
  xfr_zone_limits(cfg, r ? r->zone : NULL, &records, &bytes);
  rcu_aux_read_unlock();
  if (!(o->zone = krs_build_new(z->name, records, bytes))) object_no_memory(s);
}

/* the sub whose object this is; NULL: of one that has ended here, or whose sub is gone */
static sub_t *object_of(uint64_t token) {
  for (unsigned i = 0; i < T.n; i++) if (S[T.order[i]].o.open && S[T.order[i]].o.token == token) return &S[T.order[i]];
  return NULL;
}

static void frame_data(const ctl_kca_t *f) {
  sub_t *const s = object_of(f->token);
  if (!s) return;
  object_t *const o = &s->o;
  if (o->object == CTL_KCA_ZONE && !o->diff) {
    const krs_rc_t rc = krs_build_add(o->zone, f->data, f->len);
    if (rc == KRS_E_INTERNAL) return object_no_memory(s);
    if (rc == KRS_E_LIMIT) return zone_refused(s, o->id, krs_build_why(o->zone));
    if (rc != KRS_OK) object_wrong(s, object_name(s), krs_build_why(o->zone));
    return;
  }
  if (o->object == CTL_KCA_TIMES) return times_data(s, f->data, f->len);
  const size_t max = o->object == CTL_KCA_ROOT ? KRM_ROOT_MAX : o->object == CTL_KCA_CHANGES ? CHANGES_MAX : o->diff ? DIFF_MAX : KRM_BUCKET_MAX;
  if (o->diff && o->len + f->len > max) return diff_misfit(s, CTL_KCA_REFUSED, AFTER_OK);
  if (o->len + f->len > max) return object_wrong(s, object_name(s), "it is too long");
  if (o->len + f->len > o->cap) {
    size_t cap = o->cap ? o->cap : 4096;
    while (cap < o->len + f->len) cap *= 2;
    uint8_t *const b = realloc(o->b, cap);
    if (!b) return object_no_memory(s);
    o->b = b;
    o->cap = cap;
  }
  memcpy(o->b + o->len, f->data, f->len);
  o->len += f->len;
}

static void frame_end(const ctl_kca_t *f) {
  sub_t *const s = object_of(f->token);
  if (!s) return;
  if (f->state == CTL_KCA_BROKEN) return object_end(s, AFTER_FAILURE);
  if (s->o.object == CTL_KCA_ROOT) root_whole(s);
  else if (s->o.object == CTL_KCA_CHANGES) changes_whole(s);
  else if (s->o.object == CTL_KCA_TIMES) times_whole(s);
  else if (s->o.object == CTL_KCA_BUCKET) bucket_whole(s);
  else zone_whole(s);
}

static void frame_not_there(const ctl_kca_t *f) {
  sub_t *const s = sub_of(f->sub);
  const int need = s ? need_find(s, f->need) : -1;
  if (!s) return;
  if (need < 0 || (s->o.open && s->o.need == need)) return link_over("takes back what is not needed");
  need_end(s, need, AFTER_FAILURE);
}

static void frame_fresh(const ctl_kca_t *f) {
  sub_t *const s = sub_of(f->sub);
  if (!s || !s->now || memcmp(repl_manifest_id(s->now), f->id, CTL_KCA_ID) != 0) return;
  const ctl_when_t when = ctl_when_marked(dns_mono_ms(), L.empty, f->age, f->mark, CTL_MARK32);
  hurdle_over(s);
  s->when = s->heard ? ctl_when_later(s->when, when) : when;
  s->heard = s->fresh = true;
  spoke(s);
}

/* one line for a change, and not for the same said again */
static void frame_link(const ctl_kca_t *f) {
  const sub_t *const s = sub_of(f->sub);
  if (!s || f->up >= s->nup) return;       /* (it had more of them when this was said) */
  link_said_t l = { .view = s->view, .in_use = f->state };
  snprintf(l.feed, sizeof(l.feed), "%s", s->feed);
  snprintf(l.up, sizeof(l.up), "%s", s->up[f->up]);
  snprintf(l.text, sizeof(l.text), "%.*s", (int)f->len, (const char *)f->data);
  link_said_t *const was = &UP.l[s - S];
  const bool news = !was->view || was->in_use != l.in_use || strcmp(was->up, l.up) != 0;
  pthread_mutex_lock(&UP.mu);
  *was = l;
  pthread_mutex_unlock(&UP.mu);
  if (news && l.in_use) note(N_UP, 1, "'%s' (view '%s'): '%s'", l.feed, l.view, l.up);
  if (news && !l.in_use) note(N_DOWN, 1, "'%s' of feed '%s' (view '%s'): %s", l.up, l.feed, l.view, l.text);
}

static void link_frame(const ctl_kca_t *f) {
  switch (f->type) {
    case CTL_KCA_HELLO:
      if (f->version != CTL_KCA_VERSION) link_over("speaks another version of KCA1");
      L.greeted = true;
      break;
    case CTL_KCA_BEGIN: frame_begin(f); break;
    case CTL_KCA_DATA: frame_data(f); break;
    case CTL_KCA_END: frame_end(f); break;
    case CTL_KCA_NOT_THERE: frame_not_there(f); break;
    case CTL_KCA_FRESH: frame_fresh(f); break;
    default: frame_link(f); break;
  }
}

static void link_read(void) {
  const int64_t t0 = dns_mono_ms();
  const size_t room = sizeof(g_ib) - L.ilen;
  const ssize_t n = read(L.in, g_ib + L.ilen, room);      /* (there is always room: a whole frame does not stay) */
  if (n < 0 && (errno == EAGAIN || errno == EINTR)) return;
  if (n <= 0) return link_over(NULL);      /* it has ended, and the manager says so */
  size_t used = 0;
  L.ilen += (size_t)n;
  while (!L.over) {
    ctl_kca_t f;
    const int k = ctl_kca_next(g_ib + used, L.ilen - used, CTL_KCA_DAEMON, !L.greeted, &f);
    if (k < 0) return link_over("has sent what is no frame of KCA1");
    if (k == 0) break;
    link_frame(&f);
    used += (size_t)k;
  }
  memmove(g_ib, g_ib + used, L.ilen - used);
  L.ilen -= used;
  if (L.ilen == 0 && (size_t)n < room) L.empty = t0;      /* (all that there was) */
}

static void link_write(void) {
  while (L.olen && !L.over) {
    const ssize_t n = write(L.out, g_ob, L.olen);
    if (n < 0 && errno == EINTR) continue;
    if (n < 0 && errno == EAGAIN) return;
    if (n <= 0) return link_over(NULL);
    memmove(g_ob, g_ob + n, L.olen - (size_t)n);
    L.olen -= (size_t)n;
  }
}

static void link_close(void) {
  ends_close(L.in, L.out);
  for (unsigned i = 0; i < T.n; i++) sub_quiet(&S[T.order[i]]);
  L.in = L.out = -1;
  L.over = L.greeted = L.say = false;
  L.ilen = L.olen = 0;
}

/* Waits for the pipes of a karidns-ctrl while there is none */
static void link_take(int ms) {
  struct timespec ts;
  const int64_t t0 = dns_mono_ms();
  pthread_mutex_lock(&M.mu);
  if (M.in < 0 && ms) {
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += ms / 1000;
    ts.tv_nsec += (long)(ms % 1000) * 1000000;
    if (ts.tv_nsec >= 1000000000) ts.tv_sec++, ts.tv_nsec -= 1000000000;
    (void)pthread_cond_timedwait(&M.cv, &M.mu, &ts);
  }
  const int in = M.in, out = M.out;
  M.in = M.out = -1;
  pthread_mutex_unlock(&M.mu);
  g_worked += dns_mono_ms() - t0;
  if (in < 0) return;
  L.in = in;
  L.out = out;
  L.say = true;
  L.empty = dns_mono_ms();
  out_put(ctl_kca_put_hello(out_tail()));
  T.marks++;                               /* (this one knows of no list that the last one has brought, and brings its own before it says FRESH) */
  for (unsigned i = 0; i < T.n; i++) {
    sub_t *const s = &S[T.order[i]];
    sub_confirm(s);                        /* (what the last one has said goes past the zones of its list) */
    s->state = true;
    s->listed = false;
    s->marks = T.marks;
  }
}

/* Waits for karidns-ctrl.  A newer one ends the connection to the old one */
static void link_wait(int ms) {
  struct pollfd p[2] = { { .fd = L.in, .events = POLLIN }, { .fd = L.out, .events = POLLOUT } };
  const int64_t t0 = dns_mono_ms();
  if (ms && poll(p, 1, 0) == 0 && L.ilen == 0) L.empty = t0;      /* (work and rest can have been long) */
  const int n = poll(p, L.olen ? 2 : 1, ms);
  g_worked += dns_mono_ms() - t0;
  if (n > 0 && p[0].revents) link_read();
  pthread_mutex_lock(&M.mu);
  const bool newer = M.in >= 0;
  pthread_mutex_unlock(&M.mu);
  if (newer) link_over(NULL);
}

/* ---- which zones there are ---- */

static repl_fate_t verdict(const zone_t *z, bool local, uint32_t *to, repl_reason_t *why) {
  const sub_t *const owner = z->owner == NOBODY ? NULL : &S[z->owner];
  repl_case_t c = { .frozen = atomic_load_explicit(&g_reloading, memory_order_acquire), .local = local, .data = true, .young = !T.old, .owner = owner ? owner->num : 0 };
  uint8_t w[CTL_KCA_NAME_MAX];
  const size_t n = name_wire(z->name, w);
  if (owner && !owner->now) {              /* (only then it is asked) */
    rcu_aux_read_lock();
    zone_db_entry_t *const e = zone_entry(z);
    const zone_version_t *const v = e ? atomic_load_explicit(&e->rcu.active, memory_order_acquire) : NULL;
    const time_t deadline = e ? zone_expire_deadline(e) : 0;
    c.data = v && v->image && v->image->n_rrs > 0 && (deadline == 0 || time(NULL) <= deadline);
    rcu_aux_read_unlock();
  }
  for (unsigned i = 0; i < T.n; i++) {
    const sub_t *const s = &S[T.order[i]];
    if (s->view != z->view) continue;
    c.v[c.n++] = (repl_voice_t){ .sub = s->num, .known = s->now != NULL, .lists = s->now && repl_manifest_at(s->now, z->bucket, w, n, NULL), .spoke = s->spoke > z->over };
  }
  return repl_fate(&c, to, why);
}

/* asked once more with the lock of the registry held, directly before the zone goes */
static bool goes(void *ud, const char *name, bool local) {
  const zone_t *const z = zone_find(ud, name);
  uint32_t to;
  repl_reason_t why;
  return z && verdict(z, local, &to, &why) == REPL_GO;
}

typedef struct { void **p; size_t n, cap; } ptrs_t;
static bool push(ptrs_t *v, void *p) {
  if (v->n == v->cap) {
    void **const q = realloc(v->p, (v->cap ? v->cap * 2 : 64) * sizeof(*q));
    if (!q) return false;
    v->p = q;
    v->cap = v->cap ? v->cap * 2 : 64;
  }
  v->p[v->n++] = p;
  return true;
}

/* What a view has and what its feeds list */
typedef struct {
  const char *view;
  ptrs_t go, names, move, add, entry;      /* names: those of go; entry: those of add, whose zones are dead until they are served */
  bool *left;
  uint8_t *held;
  struct { size_t n; const char *name; uint8_t holder; } clash[CTL_KCA_SUBS];      /* names of each feed that something else has, and the first of them */
  size_t odd[CTL_KCA_SUBS];                /* ... that are too long to be the name of a zone here, and the first one of all */
  char odd_name[DNS_NAME_TEXT_SIZE];
  bool full, many;                         /* names found no room; one of them is of the manifest that shall come into force */
} look_t;

static void look_clash(look_t *k, unsigned p, const char *name, uint8_t holder) {
  if (k->clash[p].n++ == 0) k->clash[p].name = name, k->clash[p].holder = holder;
}

/* The verdicts.  false: no memory */
static bool look_fates(look_t *k) {
  for (unsigned p = 0; p <= NOBODY; p++) {
    for (zone_t *z = S[p].zones; z; z = z->next) {
      uint32_t to;
      repl_reason_t why;
      if (z->view != k->view) continue;
      const repl_fate_t f = verdict(z, replica_is_local(z->view, z->name), &to, &why);
      if (f == REPL_GO && (!push(&k->go, z) || !push(&k->names, z->name))) return false;
      if (f != REPL_HAND_OVER) continue;
      for (unsigned i = 0; i < T.n; i++) if (S[T.order[i]].num == to) z->to = T.order[i];
      if (!push(&k->move, z)) return false;
    }
  }
  return true;
}

/* The names that nobody has here yet; the first feed that lists one gets it.  One that has no room is left out, and nothing is made for it.  false: no memory, or k->many: the feed at the place cand
 * (NOBODY: none) is to get its manifest only as a whole */
static bool look_new(look_t *k, unsigned cand) {
  for (unsigned i = 0; i < T.n; i++) {
    const sub_t *const s = &S[T.order[i]];
    repl_cursor_t cur = { 0 };
    krm_entry_t e;
    if (s->view != k->view || !s->now) continue;
    while (repl_manifest_next(s->now, &cur, &e)) {
      char name[DNS_NAME_TEXT_SIZE];
      size_t next;
      if (expand_wire_name_to_buffer(e.name, e.name_len, 0, &next, name, sizeof(name)) <= 0) continue;
      if (strlen(name) > 255) {            /* (what the configuration allows too: the name of an entry has no room for more) */
        if (k->odd[T.order[i]]++ == 0 && !k->odd_name[0]) snprintf(k->odd_name, sizeof(k->odd_name), "%s", name);
        continue;
      }
      zone_t *z = zone_find(k->view, name);
      if (z && (!z->dead || z->to != NOBODY)) {      /* (to: another feed has listed it before) */
        const unsigned has = z->to != NOBODY ? z->to : z->owner;
        if (has != T.order[i] && has != NOBODY) look_clash(k, T.order[i], z->name, REPLICA_NAME_REPLICA);
        continue;
      }
      if (Z.live - k->go.n + k->add.n >= REPL_SUB_ZONES_MAX) {
        k->full = true;
        k->many = T.order[i] == cand;
        if (k->many) return false;
        continue;
      }
      if (!(z = zone_make(k->view, name, (uint16_t)cur.bucket))) return false;
      z->to = T.order[i];
      if (!push(&k->add, z)) {
        z->to = NOBODY;
        zone_reap(z);
        return false;
      }
      rcu_aux_read_lock();
      zone_db_entry_t *const en = replica_entry_new(acquire_config_snapshot(), k->view, name, s->feed);
      rcu_aux_read_unlock();
      if (!en || !push(&k->entry, en)) {
        free_zone_db_entry(en);
        return false;
      }
    }
  }
  return true;
}

static void look_free(look_t *k) {
  for (size_t i = 0; i < k->add.n; i++) {
    zone_t *const z = k->add.p[i];
    if (!z) continue;                      /* (it is served now) */
    if (i < k->entry.n) free_zone_db_entry(k->entry.p[i]);
    z->to = NOBODY;
    zone_reap(z);
  }
  free(k->go.p);
  free(k->names.p);
  free(k->move.p);
  free(k->add.p);
  free(k->entry.p);
  free(k->left);
  free(k->held);
}

/* The change is in force: the table follows */
static void look_done(look_t *k) {
  static const char *const HOLDER[] = { "", "the configuration", "the database", "a catalog zone", "another feed" };
  for (size_t i = 0; i < k->add.n; i++) if (k->held[i] != REPLICA_NAME_FREE) look_clash(k, ((zone_t *)k->add.p[i])->to, ((zone_t *)k->add.p[i])->name, k->held[i]);
  for (unsigned i = 0; i < T.n; i++) {
    const unsigned p = T.order[i];
    if (S[p].view != k->view) continue;
    if (k->clash[p].n) snprintf(S[p].clash_is, sizeof(S[p].clash_is), "%.255s, which %s has", k->clash[p].name, HOLDER[k->clash[p].holder]);
    if (k->clash[p].n > S[p].clash) note(N_CLASH, k->clash[p].n, "%s of feed '%s' (view '%s'), which %s has", k->clash[p].name, S[p].feed, k->view, HOLDER[k->clash[p].holder]);
    S[p].clash = k->clash[p].n;
    if (k->odd[p] > S[p].odd) note(N_REFUSED, k->odd[p], "%s of feed '%s' (view '%s'): the name has more than 255 characters when it is written out", k->odd_name, S[p].feed, k->view);
    S[p].odd = k->odd[p];
  }
  for (size_t i = 0; i < k->go.n; i++) {
    zone_t *const z = k->go.p[i];
    if (!k->left[i]) {                     /* (a reload has turned the verdict: its copy is written again at once) */
      P.want = true;
      continue;
    }
    note(N_GONE, 1, "%s (view '%s')", z->name, z->view);
    zone_drop(z);
  }
  for (size_t i = 0; i < k->move.n; i++) {
    zone_t *const z = k->move.p[i];
    const unsigned to = z->to;
    z->to = NOBODY;
    zone_unlink(z);
    zone_link(z, to);
  }
  for (size_t i = 0; i < k->add.n; i++) {
    zone_t *const z = k->add.p[i];
    const unsigned to = z->to;
    if (k->held[i] != REPLICA_NAME_FREE) continue;
    z->to = NOBODY;
    zone_link(z, to);
    k->add.p[i] = NULL;
  }
}

/* Which zones have the content that the manifest in force says, and which do not */
static void sub_match(sub_t *s) {
  krm_entry_t e;
  for (zone_t *z = s->zones; z; z = z->next) {
    const bool listed = zone_listed(z, s, &e), there = listed && e.state == KRM_PRESENT, away = listed && !there;
    rcu_aux_read_lock();
    zone_db_entry_t *const en = zone_entry(z);
    const zone_version_t *const v = en && away && !z->away ? atomic_load_explicit(&en->rcu.active, memory_order_acquire) : NULL;
    if (v && v->image && v->image->n_rrs > 0) note(N_AWAY, 1, "%s of feed '%s' (view '%s')", z->name, s->feed, s->view);
    z->away = away;
    const know_t k = know(z, en);
    const bool ok = there && k.known && memcmp(k.held, e.id, KRS_ID_LEN) == 0;
    if (en) entry_is(en, ok ? REPLICA_IS_ITS : REPLICA_IS_OLD);
    rcu_aux_read_unlock();
    know_ok(z, k, ok);
    if (there) zone_want(z);
  }
}

typedef enum { LOOK_OK = 0, LOOK_LATER, LOOK_NO_MEMORY, LOOK_MANY } look_rc_t;
/* The zones of a view follow the manifests that are in force, all of them in one snapshot; or nothing has changed.  cand: the place of the feed whose manifest has just been put there and comes into
 * force only when all of its zones have room; NOBODY: none */
static look_rc_t view_look(const char *view, unsigned cand) {
  look_t k = { .view = view };
  look_rc_t rc = LOOK_NO_MEMORY;
  if (!T.ready || atomic_load_explicit(&g_reloading, memory_order_acquire)) return LOOK_LATER;
  if (look_fates(&k) && look_new(&k, cand)) {
    k.left = calloc(k.go.n + 1, sizeof(*k.left));
    k.held = calloc(k.add.n + 1, sizeof(*k.held));
    if (k.left && k.held) {
      for (size_t i = 0; i < k.go.n && xfr_store_replicas_on(); i++) {      /* the disk first: what is published as gone is not back after a crash */
        zone_copy_delete(k.go.p[i]);
        if (dns_mono_ms() - g_worked >= WORK_MS) rest();
      }
      if (k.go.n) (void)xfr_store_replica_commit();
      const replica_change_t c = { .view = view, .look = (const char *const *)k.names.p, .nlook = k.go.n, .left = k.left, .goes = goes, .ud = (void *)(uintptr_t)view,
                                   .add = (zone_db_entry_t *const *)k.entry.p, .nadd = k.add.n, .held = k.held };
      const int r = c.nlook || c.nadd ? snapshot_apply_replicas(&c) : 0;
      rc = r == 0 ? LOOK_OK : r > 0 ? LOOK_LATER : LOOK_NO_MEMORY;
      if (rc != LOOK_OK && k.go.n) P.want = true;      /* (what stays has its copy again at once) */
    }
  }
  if (k.many) rc = LOOK_MANY;
  if (rc == LOOK_OK) {
    look_done(&k);
    T.full = T.full || k.full;
  }
  for (size_t i = 0; i < k.move.n && rc != LOOK_OK; i++) ((zone_t *)k.move.p[i])->to = NOBODY;
  look_free(&k);
  for (unsigned i = 0; rc == LOOK_OK && i < T.n; i++) if (S[T.order[i]].view == view) sub_match(&S[T.order[i]]);
  return rc;
}

/* The upstream has said how long ago the manifest in force was known to be the present one: so are its zones, each whose version is the one that it names, but for those that are older than their feed */
static void sub_confirm(sub_t *s) {
  if (!s->fresh) return;
  s->fresh = false;
  s->said = ctl_when_wall(dns_mono_ms(), s->when, time(NULL));
  P.want = P.want || s->unsaid;
  s->unsaid = false;
  for (zone_t *z = s->zones; z; z = z->next) {
    zone_want(z);
    rcu_aux_read_lock();
    zone_db_entry_t *const e = zone_entry(z);
    know_t k = know(z, e);
    if (k.ok && !marked(z, &k)) {
      k.when = ctl_when_later(k.when, s->when);
      entry_when(e, k.when);
    }
    know_set(z, k);                        /* (of a marked one too: it can be older than the feed from now on) */
    rcu_aux_read_unlock();
  }
}

/* What a relay may give on of the feed: called when its zones are as it says */
static void relay_show(const sub_t *s) {
  shown_t *const r = &R.s[s - S];
  if (r->now == s->now && r->state == s->turn && r->confirmed == s->shown) return;      /* (nobody else writes it) */
  repl_manifest_t *const old = r->now, *const now = repl_manifest_ref(s->now);
  pthread_mutex_lock(&R.mu);
  *r = (shown_t){ .view = s->view, .now = now, .state = s->turn, .confirmed = s->shown };
  memcpy(r->feed, s->feed, sizeof(r->feed));
  pthread_mutex_unlock(&R.mu);
  repl_manifest_free(old);
}

/* The clock of the wall was set: every time that was made of a moment is made again.  Nobody expires because of it, and nobody lives longer */
static void clock_look(void) {
  const int64_t wall = (int64_t)time(NULL) * 1000 - dns_mono_ms(), moved = wall - T.wall;
  if (moved < REPL_SUB_MOVED_MS && moved > -REPL_SUB_MOVED_MS) return;
  const bool first = T.wall == 0;
  T.wall = wall;
  if (first) return;
  for (unsigned p = 0; p <= NOBODY; p++) {
    for (zone_t *z = S[p].zones; z; z = z->next) {
      rcu_aux_read_lock();
      zone_db_entry_t *const e = zone_entry(z);
      know_t k = know(z, e);
      const time_t at = e ? atomic_load_explicit(&e->expire_at, memory_order_acquire) : 0;
      if (at) atomic_store_explicit(&e->expire_at, at + moved / 1000, memory_order_release);      /* (held over from a secondary, whose primary has said when it expires) */
      if (e && z->k.of == e->id && k.when != CTL_WHEN_NEVER) atomic_store_explicit(&e->last_successful_transfer, ctl_when_wall(dns_mono_ms(), k.when, time(NULL)), memory_order_release);
      rcu_aux_read_unlock();
      if (k.copy_ok) k.copy_ok = (uint32_t)((time_t)k.copy_ok + moved / 1000);
      know_set(z, k);
    }
  }
  for (unsigned i = 0; i < T.n; i++) {
    sub_t *const s = &S[T.order[i]];
    if (s->said) s->said = ctl_when_wall(dns_mono_ms(), s->when, time(NULL));
    s->walk.turn = WALK_AGAIN;
  }
  P.want = true;
}

/* How old what a feed has here is.  With a manifest in force that of the manifest, else of the stored copies */
static uint32_t sub_age(const sub_t *s) { return ctl_age(dns_mono_ms(), s->when); }
/* ... and what STATE says, which karidns-ctrl compares other lists with: a manifest can have come with a step that nothing has confirmed yet, and an older list would take it back.  No zone comes with a later
 * time than its manifest; one that came over from another feed can have one, and says nothing of this feed.  Without a manifest there are only the zones */
static ctl_when_t sub_newest(const sub_t *s) {
  ctl_when_t t = ctl_when_later(s->when, s->reach);
  for (const zone_t *z = s->now ? NULL : s->zones; z; z = z->next) t = ctl_when_later(t, z->k.when);
  return t;
}

/* The manifest that is whole now comes into force, or waits */
static void sub_apply(sub_t *s, int64_t now) {
  const uint8_t *id;
  if (s->pend && !s->cand && repl_pending_missing(s->pend, 0, &id) < 0) {
    s->cand = repl_pending_done(s->pend);
    if (s->cand) s->pend = NULL, s->pend_since = 0;
  }
  if (!s->cand || now < s->apply_at || (s->applied && now - s->applied < REPL_SUB_TICK_MS)) return;
  sub_confirm(s);                          /* (what was said of the manifest that goes) */
  repl_manifest_t *const old = s->now;
  s->now = s->cand;
  const look_rc_t rc = view_look(s->view, (unsigned)(s - S));
  if (rc != LOOK_OK) s->now = old;
  if (rc == LOOK_LATER) s->apply_at = now + REPL_SUB_TICK_MS;
  if (rc == LOOK_NO_MEMORY) {
    s->apply_at = again(&s->apply_tries);
    note(N_MEMORY, 1, "the manifest of feed '%s'", s->feed);
    hurdle(s, true, "no memory for its newest list");
  }
  if (rc == LOOK_MANY) {                   /* (it is not kept: its root comes again after a STATE) */
    note(N_MANY, 1, "'%s' with %llu", s->feed, (unsigned long long)repl_manifest_count(s->cand));
    repl_manifest_free(s->cand);
    s->cand = NULL;
    s->state_at = again(&s->state_tries);
    hurdle(s, true, "its newest list has more zones than this server may take");
  }
  if (rc != LOOK_OK) return;
  hurdle_over(s);
  s->reach = ctl_when_later(s->reach, s->comes);
  repl_manifest_free(old);
  s->cand = NULL;
  s->applied = now;
  s->apply_tries = s->state_tries = 0;
  s->state = true;
  s->turn = moment();
  s->list.ok = s->comes == CTL_WHEN_NEVER ? 0 : ctl_when_wall(dns_mono_ms(), s->comes, time(NULL));
  memcpy(s->list.id, repl_manifest_id(s->now), sizeof(s->list.id));
  (void)subrec_write(s, s->written);
  s->unsaid = true;
  s->heard = false;                        /* (it confirms nothing: FRESH does, which comes directly after the STATE) */
  spoke(s);
  P.want = true;
}

/* ---- the status ---- */

/* The one that expires first */
static void walk_first(time_t *first, char name[256], time_t end, const zone_t *z) {
  if (!end || (*first && *first <= end)) return;
  *first = end;
  snprintf(name, 256, "%s", z->name);
}

static void status_walk(sub_t *s) {
  walk_t *const w = &s->walk;
  const int64_t t0 = dns_mono_ms();
  const uint64_t nobody = S[NOBODY].turn;
  if (t0 < w->at || (w->turn == s->turn && w->nobody == nobody && w->shown == s->shown)) return;
  *w = (walk_t){ .turn = s->turn, .nobody = nobody, .shown = s->shown };
  for (const zone_t *z = s->zones; z; z = z->next) {
    const bool ruled = z->refused && z->refused_gen == T.gen, missing = s->now && !z->k.ok && !z->away;
    rcu_aux_read_lock();
    zone_db_entry_t *const e = zone_entry(z);
    const time_t end = e ? zone_expire_deadline(e) : 0;
    rcu_aux_read_unlock();
    walk_first(&w->expires, w->first, end, z);
    if (z->k.ok && (!w->late[0] || ctl_when_after(w->oldest, z->k.when, 0))) {
      w->oldest = z->k.when;
      snprintf(w->late, sizeof(w->late), "%s", z->name);
    }
    if (z->away) walk_first(&w->away_expires, w->gone, end, z);
    if (z->away && !w->gone[0]) snprintf(w->gone, sizeof(w->gone), "%s", z->name);
    if (missing && (!w->missing || (ruled && !w->ruled))) snprintf(w->miss, sizeof(w->miss), "%s", z->name);
    w->away += z->away;
    w->missing += missing;
    w->ruled += missing && ruled;
  }
  for (const zone_t *z = S[NOBODY].zones; z; z = z->next) w->held += z->view == s->view;
  const int64_t t1 = dns_mono_ms();
  w->at = t1 + 20 * (t1 - t0);
}

__attribute__((format(printf, 2, 3))) static void why_add(repl_status_t *o, const char *fmt, ...) {
  const size_t n = strlen(o->why);
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(o->why + n, sizeof(o->why) - n, fmt, ap);
  va_end(ap);
}
static const char *utc(time_t t, char out[32]) {
  dns_utc_text(t, out, 32);
  return out;
}

static const char *since(ctl_when_t when, char out[32]) {
  if (when == CTL_WHEN_NEVER) return "the start";
  return utc(ctl_when_wall(dns_mono_ms(), when, time(NULL)), out);
}

static void status_of(const sub_t *s, repl_status_t *o) {
  const link_said_t *const l = &UP.l[s - S];      /* (nobody else writes it) */
  const walk_t *const w = &s->walk;
  const bool link = l->view != NULL, off = link && !l->in_use;
  const uint64_t here = s->nzones + s->clash + s->odd, names = s->now ? repl_manifest_count(s->now) : 0, out = T.full && names > here ? names - here : 0;      /* (out: no zone was made of them, REPL_SUB_ZONES_MAX) */
  char t[32];
  *o = (repl_status_t){ .zones = names, .missing = w->missing + out, .unavailable = w->away, .refused = s->clash + s->odd, .held = w->held, .age = sub_age(s),
                        .nup = (uint8_t)s->nup, .expires = w->expires };
  snprintf(o->view, sizeof(o->view), "%s", s->view);
  snprintf(o->feed, sizeof(o->feed), "%s", s->feed);
  snprintf(o->first, sizeof(o->first), "%s", w->first);
  for (int i = 0; i < s->nup && link; i++) if (strcmp(s->up[i], l->up) == 0) o->up = (uint8_t)(i + 1);
  if (o->up) snprintf(o->upstream, sizeof(o->upstream), "%s", l->up);
  if (!s->now) {
    o->state = REPL_ST_NO_LIST;
    if (off) why_add(o, "nothing comes from '%s': %s", l->up, l->text);
    else why_add(o, "%s", s->hurdle[0] ? s->hurdle : link ? "it is being fetched" : "no upstream has answered since the start");
  } else if (s->when == CTL_WHEN_NEVER) {
    o->state = REPL_ST_BEHIND;
    why_add(o, "it has come and is not confirmed yet%s%s", s->hurdle[0] ? ": " : "", s->hurdle);
  } else if (o->age > (off ? REPL_SUB_OFF_S : REPL_SUB_STALE_S)) {
    o->state = REPL_ST_STALE;
    why_add(o, "not confirmed since %s", since(s->when, t));
    if (off) why_add(o, ", nothing comes from '%s': %s", l->up, l->text);
    else if (s->hurdle[0]) why_add(o, ", '%s': %s", l->up, s->hurdle);
    else if (L.in < 0 || !link) why_add(o, ", karidns-ctrl does not run");
    else if (strcmp(l->text, "in use") != 0) why_add(o, ", '%s': %s", l->up, l->text);
    else why_add(o, ", '%s' does not reach the server where the zones begin", l->up);
  } else if (!s->stuck && !s->heard && o->age > REPL_SUB_OFF_S) {      /* (one step after the other comes, and none is the present list: LINK says how far) */
    o->state = REPL_ST_BEHIND;
    why_add(o, "its lists come later than they change, not confirmed since %s", since(s->when, t));
    if (link) why_add(o, ", '%s': %s", l->up, l->text);
  } else if (w->missing || w->away || out) {
    o->state = REPL_ST_BEHIND;
    if (!w->missing && out) why_add(o, "%llu of its zones have no room: this server takes no more zones of feeds", (unsigned long long)out);
    if (w->missing) why_add(o, w->ruled ? "a rule of this server refuses %s" : "%s has not come yet", w->miss);
    if (w->missing && off) why_add(o, ", '%s': %s", l->up, l->text);      /* (it can lack a zone and be there all the same) */
  } else if (s->stuck) {
    o->state = REPL_ST_BEHIND;
    why_add(o, "%s", s->hurdle);
  } else if (w->late[0] && ctl_age(dns_mono_ms(), w->oldest) > REPL_SUB_STALE_S) {      /* (the list of the upstream names it) */
    o->state = REPL_ST_STALE;
    why_add(o, "%s is older than its feed at the upstream, not confirmed since %s", w->late, since(w->oldest, t));
  } else if (s->pend || s->cand) {
    o->state = REPL_ST_BEHIND;
    why_add(o, "a newer list is being fetched");
  } else if (s->clash || s->odd) {
    o->state = REPL_ST_REFUSED;
    if (s->clash) why_add(o, "for example %s", s->clash_is);
    else why_add(o, "a name has more than 255 characters when it is written out");
  }
  if (w->away) why_add(o, "%s%s has no version at the upstream", o->why[0] ? "; " : "", w->gone);
  if (w->away_expires) why_add(o, " and expires %s", utc(w->away_expires, t));
}

static void status_look(void) {
  static repl_status_t st[CTL_KCA_SUBS];
  for (unsigned i = 0; i < T.n; i++) {
    status_walk(&S[T.order[i]]);
    status_of(&S[T.order[i]], &st[i]);
  }
  pthread_mutex_lock(&ST.mu);
  memcpy(ST.s, st, T.n * sizeof(*st));
  ST.n = T.n;
  pthread_mutex_unlock(&ST.mu);
}

/* ---- what is asked for ---- */

static bool need_room(const sub_t *s) { return s->nneeds < CTL_KCA_NEEDS && L.olen + NEED_LEN <= OUT_NEEDS; }

static void sub_ask(sub_t *s, int64_t now) {
  const uint8_t *id;
  for (int b = 0; s->pend && now >= s->bucket_at && need_room(s) && (b = repl_pending_missing(s->pend, (unsigned)b, &id)) >= 0; b++)
    if (!s->bucket_need[b]) s->bucket_need[b] = need_open(s, CTL_KCA_BUCKET, (uint16_t)b, NULL, id);
  while (s->due && need_room(s)) {
    zone_t *const z = s->due;
    krm_entry_t e;
    s->due = z->wnext;
    z->wait = WAIT_NOT;
    if (z->dead) {
      zone_reap(z);
    } else if (&S[z->owner] != s) {
      zone_want(z);
    } else if (!z->k.ok && !z->need && zone_listed(z, s, &e) && e.state == KRM_PRESENT && !(z->refused == ctl_get64(e.id) && z->refused_gen == T.gen)) {
      z->need = need_open(s, CTL_KCA_ZONE, 0, z, e.id);
    }
  }
}

static void say(int64_t now) {
  size_t n = CTL_KCA_HDR + 4;
  if (!T.ready) return;                    /* (how old the copies are is not known yet, and a STATE without that would let any list in) */
  for (unsigned i = 0; i < T.n; i++) n += S[T.order[i]].nsay;
  if (L.say && L.olen + n + 2 * CTL_KCA_SUBS * STATE_LEN <= sizeof(g_ob)) {      /* (what is left is for the STATEs and DONEs) */
    for (unsigned i = 0; i < T.n; i++) {
      const sub_t *const s = &S[T.order[i]];
      memcpy(out_tail(), s->say, s->nsay);
      out_put(s->nsay);
    }
    out_put(ctl_kca_put_subs(out_tail(), T.n));
    L.say = false;
  }
  for (unsigned i = 0; i < T.n && !L.say; i++) {
    sub_t *const s = &S[T.order[i]];
    if (s->state_at && now >= s->state_at) {
      s->state = true;
      s->state_at = 0;
    }
    if (s->state && L.olen + STATE_LEN + CTL_KCA_SUBS * DONE_LEN <= sizeof(g_ob)) {
      const ctl_when_t when = sub_newest(s);
      const int64_t ms = dns_mono_ms();
      const uint32_t age = ctl_age(ms, when);
      const size_t n = s->now || ctl_is_zero(s->list.id, CTL_KCA_HAD) ? ctl_kca_put_state(out_tail(), s->num, s->now ? repl_manifest_id(s->now) : NULL, age) : ctl_kca_put_had(out_tail(), s->num, s->list.id, age);
      ctl_kca_put_mark(out_tail(), ms, when);
      out_put(n);
      s->state = false;
    }
    sub_ask(s, now);
  }
}

/* ---- the configuration ---- */

static void sub_free(unsigned p) {
  sub_t *const s = &S[p];
  sub_quiet(s);
  while (s->zones) {
    zone_t *const z = s->zones;
    zone_unlink(z);
    zone_link(z, NOBODY);
  }
  for (int list = 0; list < 2; list++) {   /* what waits: it is held over, or dead */
    for (zone_t *z = list ? s->later : s->due, *next; z; z = next) {
      next = z->wnext;
      z->wait = WAIT_NOT;
      if (z->dead) zone_reap(z);
      else zone_want(z);
    }
  }
  repl_manifest_free(s->now);
  s->now = NULL;
  relay_show(s);
  repl_manifest_free(s->cand);
  repl_pending_free(s->pend);
  pthread_mutex_lock(&UP.mu);
  UP.l[p].view = NULL;
  pthread_mutex_unlock(&UP.mu);
  memset(s, 0, sizeof(*s));
}

/* the place of a feed: the one that it has, or a free one, which is there because the parser allows no more of them */
static unsigned sub_place(const char *view, const char *feed) {
  unsigned p = 0;
  while (p < CTL_KCA_SUBS && !(S[p].num && S[p].view == view && strcasecmp(S[p].feed, feed) == 0)) p++;
  for (unsigned i = 0; p == CTL_KCA_SUBS; i++) if (!S[i].num) p = i;
  return p;
}

static void sub_set(unsigned p, const char *view, const replicate_t *r) {
  sub_t *const s = &S[p];
  ctl_kca_up_t up[CTL_KCA_UPSTREAMS];
  if (!s->num) {
    s->num = ++T.last;                     /* (2^32 reloads that each bring a new feed do not come) */
    s->when = s->shown = s->comes = s->reach = CTL_WHEN_NEVER;
    s->marks = T.marks + 1;                /* (no list has come) */
    s->view = view;
    s->state = true;
  }
  snprintf(s->feed, sizeof(s->feed), "%s", r->name);
  for (int i = 0; i < r->nup; i++) {
    memset(&up[i], 0, sizeof(up[i]));
    snprintf(up[i].name, sizeof(up[i].name), "%s", r->up[i].name);
    snprintf(s->up[i], sizeof(s->up[i]), "%s", r->up[i].name);
    up[i].addr.family = r->up[i].addr.family == AF_INET ? 4 : 6;
    up[i].addr.port = r->up[i].addr.port;
    memcpy(up[i].addr.addr, r->up[i].addr.addr, up[i].addr.family == 4 ? 4 : 16);
  }
  uint8_t b[CTL_KCA_SUB_MAX];
  const size_t n = ctl_kca_put_sub(b, s->num, s->feed, up, (unsigned)r->nup);
  if (n != s->nsay || memcmp(b, s->say, n) != 0) L.say = L.in >= 0;
  memcpy(s->say, b, n);
  s->nsay = n;
  s->nup = r->nup;
}

/* The feeds of the configuration that is in force, and the zones as its snapshot has them */
static void subs_renew(const server_config_t *cfg) {
  uint8_t order[CTL_KCA_SUBS];
  const replicate_t *all[CTL_KCA_SUBS];
  const char *view[CTL_KCA_SUBS];
  unsigned n = 0;
  for (const view_config_t *v = cfg->views; v; v = v->next)
    for (const replicate_t *r = v->replicates; r; r = r->next) view[n] = zone_view_name(v->name), all[n++] = r;
  for (unsigned p = 0; p < CTL_KCA_SUBS; p++) {
    bool there = false;
    for (unsigned i = 0; i < n; i++) there = there || (S[p].num && S[p].view == view[i] && strcasecmp(S[p].feed, all[i]->name) == 0);
    if (there || !S[p].num) continue;
    sub_free(p);
    L.say = L.in >= 0;
  }
  for (unsigned i = 0; i < n; i++) {
    order[i] = (uint8_t)sub_place(view[i], all[i]->name);
    sub_set(order[i], view[i], all[i]);
  }
  memcpy(T.order, order, n);
  T.n = n;
  T.gen = cfg->generation;
}

/* The rebuilds since the last time, one or more, have let go what the configuration or the database has now.  Another entry has its name when a zone { } has come and gone meanwhile: that is held over now, and nothing
 * that was known of the zone is true of it.  zones_adopt() follows, and takes it as it finds it */
static void zones_sync(void) {
  bool gone = false;
  for (unsigned p = 0; p <= NOBODY; p++) {
    for (zone_t *z = S[p].zones, *next; z; z = next) {
      next = z->next;
      rcu_aux_read_lock();
      const zone_db_entry_t *const e = zone_entry(z);
      const bool same = e && e->id == z->k.of;
      rcu_aux_read_unlock();
      if (same) continue;
      zone_copy_delete(z);
      zone_drop(z);
      gone = true;
    }
  }
  if (gone) (void)xfr_store_replica_commit();
  P.want = true;
}

/* ---- the thread ---- */

static void views_look(int64_t now) {
  if (atomic_load_explicit(&g_replica_recheck, memory_order_relaxed) && atomic_exchange(&g_replica_recheck, false)) T.look = true;
  if (!T.old && now - T.start >= REPL_YOUNG_MS) T.old = T.look = true;
  if (T.full && Z.live < REPL_SUB_ZONES_MAX) T.look = true;
  if (!T.look || now < T.look_at) return;
  look_rc_t rc = LOOK_OK;
  T.full = false;
  for (unsigned i = 0; i < T.n; i++) {     /* (what one view has to wait for holds up no other one) */
    bool first = true;
    for (unsigned k = 0; k < i; k++) first = first && S[T.order[k]].view != S[T.order[i]].view;
    const look_rc_t one = first ? view_look(S[T.order[i]].view, NOBODY) : LOOK_OK;
    if (one > rc) rc = one;
  }
  T.look = rc != LOOK_OK;
  if (rc == LOOK_OK && !T.full) T.look_tries = 0;
  else T.look_at = rc == LOOK_LATER ? now + REPL_SUB_TICK_MS : again(&T.look_tries);
}

/* The generation of a configuration that is in force with its zones and that the feeds are not from; 0: there is none.  gen: that one, when it is still so, has its feeds afterwards */
static uint64_t config_new(uint64_t gen) {
  rcu_aux_read_lock();
  const server_config_t *const cfg = acquire_config_snapshot();
  const zone_db_snapshot_t *const snap = acquire_zone_snapshot();
  const bool is = cfg && snap && !atomic_load_explicit(&g_reloading, memory_order_acquire) && snap->built_gen == cfg->generation && T.gen != cfg->generation && (!gen || gen == cfg->generation);
  const uint64_t r = is ? cfg->generation : 0;
  if (is && gen) subs_renew(cfg);
  rcu_aux_read_unlock();
  return r;
}

static void work(int64_t *tick) {
  const int64_t now = dns_mono_ms();
  const uint64_t gen = config_new(0);
  if (gen) zones_sync();                   /* (first: subs_renew() gives zones another owner, and they have to be those that are served) */
  if (gen && config_new(gen)) {
    if (!T.first_gen) T.first_gen = T.gen;
    T.adopt = T.look = true;
    T.look_at = 0;
  }
  if (T.adopt && now >= T.look_at) {
    T.adopt = !zones_adopt();
    if (T.adopt) T.look_at = again(&T.look_tries);
  }
  if (!T.ready && T.gen && !T.adopt) start_some();
  views_look(now);
  for (unsigned i = 0; i < T.n; i++) {
    sub_t *const s = &S[T.order[i]];
    sub_apply(s, now);
    if (now >= *tick) sub_confirm(s);
    if (now >= *tick) later_look(s, now);
  }
  if (now >= *tick) {
    clock_look();
    unread_look(now);
    status_look();
    notes_say(now);
    *tick = now + REPL_SUB_TICK_MS;
  }
  for (unsigned i = 0; i < T.n; i++) {
    sub_t *const s = &S[T.order[i]];
    if (!s->fresh && ctl_when_after(s->shown, s->when, 0)) s->turn = moment();      /* (a manifest that is new here can be one that was confirmed earlier) */
    if (!s->fresh) s->shown = s->when;
    relay_show(s);
  }
  if (xfr_store_replica_room()) P.want = true;
  if (!P.on && T.ready && pass_due(now) && xfr_store_replicas_on()) pass_begin();
  if (P.on) pass_some();
  if (L.in >= 0) {
    say(now);
    link_write();
  }
}

static void turn(int64_t *tick) {
  if (!T.start) T.start = g_worked = dns_mono_ms();
  const int wait = P.on || (T.gen && !T.ready && !T.adopt) ? 0 : REPL_SUB_TICK_MS;      /* (0: there is work to go on with) */
  if (L.in < 0) link_take(wait);
  else link_wait(wait);
  if (!L.over) work(tick);
  if (L.over) link_close();
  rest();
}

static void all_free(void) {
  link_close();
  for (unsigned p = 0; p < CTL_KCA_SUBS; p++) if (S[p].num) sub_free(p);
  while (S[NOBODY].zones) zone_drop(S[NOBODY].zones);
  free(Z.slot);
  free(P.sub);
  for (size_t i = 0; i < P.nleft; i++) free(P.left[i].name);
  free(P.left);
  memset(&Z, 0, sizeof(Z));
  memset(&T, 0, sizeof(T));
  memset(&P, 0, sizeof(P));
}

static void *repl_sub_thread(void *arg) {
  int64_t tick = 0;
  (void)arg;
  dns_thread_name("kd-repl-in");
  rcu_aux_thread_pin();
  while (!TEST_THREADS_STOPPING()) {
    if (!atomic_load_explicit(&g_privilege_drop_complete, memory_order_acquire) || (!T.tried && !(T.tried = xfr_store_replicas_tried()))) usleep(10000);
    else turn(&tick);
  }
  all_free();
  rcu_aux_thread_unpin();
  return NULL;
}

void repl_sub_config(void) {
  const server_config_t *const cfg = acquire_config_snapshot();
  bool any = false;
  pthread_t t;
  for (const view_config_t *v = cfg ? cfg->views : NULL; v; v = v->next) any = any || v->replicates;
  if (g_started || !any) return;
  if (pthread_create(&t, NULL, repl_sub_thread, NULL) != 0) {
    syslog(LOG_WARNING, "[CTRL] the thread of the feeds of other servers cannot be started: none of their zones is taken until a reload can start it");
    return;
  }
  pthread_detach(t);
  g_started = true;
  if (atomic_load_explicit(&g_privilege_drop_complete, memory_order_acquire) && !xfr_store_active() && db_store_dir_cfg(cfg, NULL, NULL))      /* (a reload: the sandbox opens no store any more) */
    syslog(LOG_WARNING, "[CTRL] the zones of the feeds of other servers are in memory only until the next restart: this server was started without a zone store");
}
