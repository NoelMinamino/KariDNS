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
#include <syslog.h>
#include <unistd.h>
#include "ctl_kcr.h"
#include "dns_config_parser.h"
#include "dns_epoch_rcu.h"
#include "dns_server_internal.h"
#include "dns_snapshot_rcu.h"
#include "dns_thread_name.h"
#include "dns_utils.h"
#include "dns_wire.h"
#include "dns_zone_krs.h"
#include "dns_zone_settings.h"

_Static_assert(KARIDNS_FEEDS_MAX == CTL_KCR_FEEDS && KARIDNS_FEED_PEERS_MAX == CTL_KCR_PEERS && KRS_ID_LEN == CTL_KCR_ID, "the configuration, KRS1 and KCR1 have the same limits");

#define WORK_MS 4                          /* the thread works so long, and then rests as long as it worked */
#define NEWS_SIZE 65536                    /* names of zones that were published, until the thread looks: about 2,000.  More: every zone is looked at */

/* ---- what other threads leave here ---- */

static struct {
  pthread_mutex_t mu;
  pthread_cond_t cv;
  int in, out;                             /* the pipes of the newest karidns-ctrl that the thread has not taken yet; -1: none */
  uint8_t *news[2];                        /* the publications: view (a pointer, interned), length (1), name.  One is written, the other one read */
  size_t len;
  int cur;
  bool lost;                               /* there was no room */
} M = { .mu = PTHREAD_MUTEX_INITIALIZER, .cv = PTHREAD_COND_INITIALIZER, .in = -1, .out = -1 };
static bool g_started;                     /* the control thread's (and the start's) */
static _Atomic bool g_reloading;
static _Atomic(const char *) g_trouble;    /* why the thread cannot do its work now; NULL: it can */

/* A version of a zone is in force (zone_publish_ex(), with the writer lock of the zone).  A few octets are copied under a lock that nobody holds for longer than that */
static void published(const char *view, const char *zone) {
  const size_t n = strlen(zone);
  pthread_mutex_lock(&M.mu);
  if (n > 255 || M.len + sizeof(view) + 1 + n > NEWS_SIZE) {
    M.lost = true;
  } else {
    uint8_t *const p = M.news[M.cur] + M.len;
    memcpy(p, &view, sizeof(view));
    p[sizeof(view)] = (uint8_t)n;
    memcpy(p + sizeof(view) + 1, zone, n);
    M.len += sizeof(view) + 1 + n;
  }
  pthread_mutex_unlock(&M.mu);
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

void repl_pub_prepare(void) {
  uint8_t d[EVP_MAX_MD_SIZE];
  unsigned n;
  (void)EVP_Digest("", 0, d, &n, EVP_sha384(), NULL);      /* (when it does not work, the zones have no id, and that is said then) */
}

/* ---- the table: the zones of the feeds.  Of the thread, as everything below ---- */

#define FEED_FRAME (CTL_KCR_HDR + 4 + CTL_NAME_LEN * (1 + CTL_KCR_PEERS))

typedef struct {
  char *name;                              /* absolute, lower case */
  uint8_t view;                            /* in T.view */
  bool due;                                /* in T.due */
  uint16_t feeds;                          /* the feeds that have it, a bit for each */
  uint16_t known, said;                    /* those that were told of it, and of these those that have its present state */
  uint64_t order, set;                     /* the state that was looked at last: the number of its publication and a hash of its settings (set 0: unavailable) */
} pub_zone_t;

typedef struct {
  char name[CTL_NAME_LEN];
  uint8_t view;
  bool owed;                               /* something was said of it since its last COMPLETE, or it had none */
  bool told, late;                         /* in the log: that it had a whole set, and that it has none for long */
  int64_t since;                           /* it has no whole set since then */
} pub_feed_t;

typedef struct {
  uint64_t gen;                            /* of the configuration it was made from; 0: there is none */
  char view[KARIDNS_FEEDS_MAX][KARIDNS_VIEW_NAME_MAX];
  uint64_t token[KARIDNS_FEEDS_MAX];       /* of each view: repl_set_state() before the first zone was looked at */
  unsigned nviews, nfeeds;
  pub_feed_t feed[KARIDNS_FEEDS_MAX];
  pub_zone_t *zone;
  uint8_t *said;                           /* the FEED frames of karidns-ctrl, and FEEDS behind them */
  size_t nsaid;
  uint32_t *slot, *due;                    /* slot: open addressing, index + 1; due: a stack */
  size_t n, cap, mask, ndue;
} pub_table_t;

static pub_table_t T;

static struct {
  int in, out;                             /* -1: no connection */
  bool over, greeted, fresh;               /* fresh: nothing was said on it yet */
  uint8_t ib[CTL_KCR_WANT_MAX * 2];
  size_t ilen;
  bool want, cancel;                       /* a WANT that has no END yet */
  uint64_t token;
  uint16_t feed;
  uint8_t zone[CTL_KCR_NAME_MAX];
  uint16_t zone_len;
} L = { .in = -1, .out = -1 };

static int64_t g_worked;                   /* the thread works since then */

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

static void table_free(pub_table_t *t) {
  for (size_t i = 0; i < t->n; i++) free(t->zone[i].name);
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

static void look_later(pub_zone_t *z) {
  if (z->due) return;
  z->due = true;
  T.due[T.ndue++] = (uint32_t)(z - T.zone);
}

static int name_cmp(const void *a, const void *b) { return strcmp(a, *(char *const *)b); }

static int view_index(const pub_table_t *t, const char *name) {
  for (unsigned i = 0; i < t->nviews; i++) if (strcasecmp(t->view[i], name) == 0) return (int)i;
  return -1;
}

/* The zones of a view that its feeds have, from the configuration: one whose file is missing or broken is in the table like any other, and will be unavailable */
static bool table_view(pub_table_t *t, const view_config_t *v, unsigned vi, unsigned first) {
  for (const zone_config_t *c = v->zones; c; c = c->next) {
    char name[DNS_NAME_TEXT_SIZE];
    uint16_t feeds = 0;
    unsigned i = first;
    if (!c->type || strcmp(c->type, "master") != 0 || !c->domain || strlen(c->domain) >= sizeof(name)) continue;
    size_t k = 0;
    for (; c->domain[k]; k++) name[k] = lower(c->domain[k]);
    name[k] = '\0';
    for (const publish_feed_t *f = v->feeds; f; f = f->next, i++)
      if (!f->zones || bsearch(name, f->zones, (size_t)f->nzones, sizeof(char *), name_cmp)) feeds |= (uint16_t)(1u << i);
    if (!feeds) continue;
    pub_zone_t *const z = &t->zone[t->n];
    if (!(z->name = strdup(name))) return false;
    z->view = (uint8_t)vi;
    z->feeds = feeds;
    *slot_of(t, vi, name) = (uint32_t)++t->n;
  }
  return true;
}

/* The table of the configuration that is in force; within a read section.  false: no memory */
static bool table_make(pub_table_t *t, const server_config_t *cfg) {
  size_t cap = 0;
  memset(t, 0, sizeof(*t));
  t->gen = cfg->generation;
  for (const view_config_t *v = cfg->views; v; v = v->next)
    for (const zone_config_t *c = v->feeds ? v->zones : NULL; c; c = c->next) cap++;
  if (!table_room(t, cap) || !(t->said = malloc(KARIDNS_FEEDS_MAX * FEED_FRAME + FEED_FRAME))) return false;
  for (const view_config_t *v = cfg->views; v; v = v->next) {
    if (!v->feeds) continue;
    const unsigned vi = t->nviews++, first = t->nfeeds;
    snprintf(t->view[vi], sizeof(t->view[vi]), "%s", v->name);
    if (repl_set_state(v->name, &t->token[vi])) t->token[vi] = 0;
    for (const publish_feed_t *f = v->feeds; f; f = f->next) {
      t->nsaid += ctl_kcr_put_feed(t->said + t->nsaid, (uint16_t)t->nfeeds, f->name, f->peers, (unsigned)f->npeers);
      pub_feed_t *const p = &t->feed[t->nfeeds++];
      snprintf(p->name, sizeof(p->name), "%s", f->name);
      p->view = (uint8_t)vi;
      p->owed = true;
      for (unsigned i = 0; i < T.nfeeds; i++) {      /* what the log has heard of it stays */
        if (strcmp(T.feed[i].name, p->name) != 0) continue;
        p->told = T.feed[i].told;
        p->late = T.feed[i].late;
        p->since = T.feed[i].since;
      }
    }
    if (!table_view(t, v, vi, first)) return false;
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

/* Waits for karidns-ctrl; out: also until it takes something again */
static void link_wait(int ms, bool out) {
  struct pollfd p[2] = { { .fd = L.in, .events = POLLIN }, { .fd = L.out, .events = POLLOUT } };
  if (L.over) return;
  if (poll(p, out ? 2 : 1, ms) > 0 && p[0].revents) link_read();
  if (link_new()) link_over(NULL);
  g_worked = dns_mono_ms();
}

/* At most half of a CPU */
static void rest(void) {
  const int64_t ms = dns_mono_ms() - g_worked;
  if (ms >= WORK_MS) link_wait(ms > 1000 ? 1000 : (int)ms, false);
}

/* All of it.  false: the connection is over */
static bool put(const uint8_t *p, size_t n) {
  int64_t moved = dns_mono_ms();
  while (n && !L.over) {
    const ssize_t k = write(L.out, p, n);
    if (k > 0) {
      p += k;
      n -= (size_t)k;
      moved = dns_mono_ms();
    } else if (k < 0 && errno == EAGAIN) {
      const int64_t left = moved + REPL_STALL_MS - dns_mono_ms();
      if (left <= 0) link_over("has taken nothing of a zone for 30 s");
      else link_wait(left > 1000 ? 1000 : (int)left, true);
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
  uint32_t serial;
  uint64_t order, set;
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

static uint64_t hash_more(uint64_t h, const void *p, size_t n) {
  for (const uint8_t *b = p; n--; b++) h = (h ^ *b) * 1099511628211ULL;
  return h;
}

static bool tags_take(int k, uint64_t gen, const ecs_tag_def_t *from, int n) {
  if (g_tags[k].gen == gen && g_tags[k].from == from && g_tags[k].n == n) return true;
  free_ecs_tags_array(g_tags[k].def, g_tags[k].n);
  memset(&g_tags[k], 0, sizeof(g_tags[k]));
  if (n > 0 && !(g_tags[k].def = clone_ecs_tags_array(from, n))) return false;
  uint64_t h = 14695981039346656037ULL;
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

/* its settings, as karicheck zone --content-id has them (tools/admin/karicheck.c kc_content_id()).  PIN_NONE: they do not fit */
static pin_rc_t settings_take(pin_t *p, server_config_t *cfg, const zone_db_entry_t *e, const zone_image_t *img) {
  static char text[KARIDNS_SETTINGS_MAX + 1], canon[KARIDNS_SETTINGS_MAX + 1];
  char err[200];
  int nt = 0;
  const zone_config_t *const z = zone_entry_config(cfg, e);
  const zone_ext_t *const x = z ? zext(z) : NULL;
  const acl_entry_t *const trusted = zone_image_ecs_trusted(img, &nt);
  size_t n = zone_settings_render_in_view(cfg, z, zone_vname(e), false, text, sizeof(text));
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
  uint64_t h = hash_more(14695981039346656037ULL, canon, n);
  for (int k = 0; k < 2; k++) {
    p->o.conf_tags[k] = g_tags[k].def;
    p->o.conf_tag_count[k] = g_tags[k].n;
    h = hash_more(h, &g_tags[k].hash, sizeof(g_tags[k].hash));
  }
  p->set = h | 1;
  return PIN_OK;
}

/* The version of the zone that is served now.  PIN_OK: pin_drop() has to follow, and until then everything in p stays; the next pin_take() writes over it */
static pin_rc_t pin_take(const pub_zone_t *z, pin_t *p) {
  memset(p, 0, sizeof(*p));
  rcu_aux_read_lock();
  server_config_t *const cfg = acquire_config_snapshot();
  zone_db_snapshot_t *const snap = acquire_zone_snapshot();
  pin_rc_t rc = cfg && snap && cfg->generation == T.gen && snap->built_gen == T.gen ? PIN_NONE : PIN_LATER;
  zone_db_entry_t *const e = rc == PIN_NONE ? snapshot_get_zone_in_view(snap, T.view[z->view], z->name) : NULL;
  if (e && e->kind == ZONE_KIND_PRIMARY) {
    p->order = atomic_load_explicit(&e->publish_order, memory_order_seq_cst);      /* (before the version: a publication between the two is seen again by its notice) */
    zone_version_t *const v = atomic_load_explicit(&e->rcu.active, memory_order_acquire);
    const zone_image_t *const img = v ? v->image : NULL;
    const uint32_t soa = img && img->n_rrs > 0 ? zone_image_apex_soa(img) : ZONE_IMAGE_NONE;
    if (soa != ZONE_IMAGE_NONE && zone_image_rr_rdlen(img, soa) >= 20) rc = settings_take(p, cfg, e, img);
    if (rc == PIN_OK) {
      p->serial = ctl_get32(zone_image_rr_rdata(img, soa) + zone_image_rr_rdlen(img, soa) - 20);      /* (the last five fields have 4 octets each) */
      xfr_entry_hold(e);
      atomic_fetch_add_explicit(&v->xfr_refs, 1, memory_order_acq_rel);
      p->entry = e;
      p->ver = v;
      p->o.apex = z->name;
    }
  }
  rcu_aux_read_unlock();
  return rc;
}

static void pin_drop(pin_t *p) {
  if (!p->entry) return;
  atomic_fetch_sub_explicit(&p->ver->xfr_refs, 1, memory_order_acq_rel);
  xfr_entry_release(p->entry);
  p->entry = NULL;
}

/* The records of the zone through a writer.  KRS_E_INTERNAL is not the fault of the zone: g_trouble says it, and it is tried again */
static krs_rc_t zone_write(const pin_t *p, krs_sink_fn sink, uint8_t id[KRS_ID_LEN], uint64_t *size) {
  const char *why = "out of memory";
  krs_image_t *const im = krs_image_new(p->ver->image, &p->o);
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

/* ---- what is said of the zones ---- */

static bool say_gone(unsigned feed, const char *name) {
  uint8_t b[CTL_KCR_WANT_MAX], w[CTL_KCR_NAME_MAX];
  T.feed[feed].owed = true;
  return put(b, ctl_kcr_put_gone(b, (uint16_t)feed, w, name_wire(name, w)));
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
  const pin_rc_t pr = pin_take(z, &p);
  if (pr == PIN_LATER) return false;
  bool there = pr == PIN_OK;
  if (p.order == z->order && p.set == z->set && !(z->feeds & ~z->said)) {
    pin_drop(&p);
    return true;
  }
  if (there) {
    const krs_rc_t rc = zone_write(&p, id_sink, id, &size);
    pin_drop(&p);
    if (rc == KRS_E_INTERNAL || rc == KRS_E_SINK) return false;
    there = rc == KRS_OK;
  }
  z->order = p.order;
  z->set = there ? p.set : 0;
  z->said = 0;
  const size_t n = name_wire(z->name, w);
  for (unsigned i = 0; i < T.nfeeds; i++) {
    if (!(z->feeds >> i & 1)) continue;
    T.feed[i].owed = true;
    z->known |= (uint16_t)(1u << i);
    if (!put(b, ctl_kcr_put_zone(b, (uint16_t)i, w, n, p.serial, size, there ? id : NULL))) return false;
    z->said |= (uint16_t)(1u << i);
  }
  return true;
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

/* The zone of the WANT, as it is now, when it is still in the feed.  false: not now */
static bool want_serve(void) {
  uint8_t id[KRS_ID_LEN] = { 0 }, b[CTL_KCR_WANT_MAX];
  char name[DNS_NAME_TEXT_SIZE];
  uint64_t size = 0;
  size_t next;
  uint8_t status = CTL_KCR_NOT_THERE;
  pin_t p = { 0 };
  const pub_zone_t *const z = L.feed < T.nfeeds && expand_wire_name_to_buffer(L.zone, L.zone_len, 0, &next, name, sizeof(name)) > 0
                                  ? table_find(&T, T.feed[L.feed].view, name) : NULL;
  const pin_rc_t pr = L.cancel || !z || !(z->feeds >> L.feed & 1) ? PIN_NONE : pin_take(z, &p);
  if (pr == PIN_LATER) return false;
  if (pr == PIN_OK) {
    S.len = 0;
    status = CTL_KCR_FAILED;
    if (put(b, ctl_kcr_put_token(b, CTL_KCR_BEGIN, L.token)) && zone_write(&p, data_sink, id, &size) == KRS_OK && data_put()) status = CTL_KCR_OK;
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
  const server_config_t *const cfg = acquire_config_snapshot();
  const view_config_t *v = cfg ? cfg->views : NULL;
  const char *const why = server_state(cfg, acquire_zone_snapshot());
  *token = cfg ? cfg->generation : 0;
  if (why) return why;
  while (v && strcasecmp(v->name, view) != 0) v = v->next;
  if (!v) return "the view is not in the configuration in force";
  if (cfg->database.enabled && !v->database_none) return "the view takes zones from the database, and these cannot be in a feed yet";
  return atomic_load_explicit(&g_trouble, memory_order_acquire);
}

/* A whole set is said to be one, when it is */
static void sets_look(void) {
  for (unsigned i = 0; i < T.nfeeds && !L.over; i++) {
    pub_feed_t *const f = &T.feed[i];
    uint8_t b[64];
    char left[80];
    uint64_t token;
    rcu_aux_read_lock();
    const char *why = repl_set_state(T.view[f->view], &token);
    rcu_aux_read_unlock();
    if (!why && token != T.token[f->view]) T.gen = 0, why = "the configuration has changed";      /* (the table is made again) */
    if (!why && T.ndue) snprintf(left, sizeof(left), "%zu of its zones are still to be read", T.ndue), why = left;
    if (!why) {
      if (f->owed && !put(b, ctl_kcr_put_complete(b, (uint16_t)i))) return;
      f->owed = f->late = false;
      f->since = 0;
      if (f->told) continue;
      f->told = true;
      size_t n = 0, no = 0;
      for (size_t k = 0; k < T.n; k++) if (T.zone[k].feeds >> i & 1) n++, no += T.zone[k].set == 0;
      syslog(LOG_NOTICE, "[CTRL] feed '%s' has its first complete set: %zu zone%s, %zu of them unavailable", f->name, n, n == 1 ? "" : "s", no);
      continue;
    }
    const int64_t now = dns_mono_ms();
    if (!f->since) f->since = now;
    if (f->late || now - f->since < REPL_LATE_MS) continue;
    f->late = true;
    syslog(LOG_WARNING, "[CTRL] (ctrl.feed.incomplete) feed '%s' has had no complete set for %d s: %s.  Peers keep the set they have", f->name, REPL_LATE_MS / 1000, why);
  }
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
  for (size_t i = 0; lost && i < T.n; i++) look_later(&T.zone[i]);
  for (size_t at = 0; at < len;) {
    const char *view;
    char name[256];
    const size_t n = b[at + sizeof(view)];
    memcpy(&view, b + at, sizeof(view));
    for (size_t k = 0; k < n; k++) name[k] = lower((char)b[at + sizeof(view) + 1 + k]);
    name[n] = '\0';
    at += sizeof(view) + 1 + n;
    const int vi = view_index(&T, view);
    pub_zone_t *const z = vi < 0 ? NULL : table_find(&T, (unsigned)vi, name);
    if (z) look_later(z);
  }
}

/* A new table takes the place of the old one: karidns-ctrl hears of the feeds and of the zones that have gone, and every zone is looked at.  false: not now */
static bool table_renew(void) {
  pub_table_t t;
  uint16_t same = 0;                       /* the feeds that karidns-ctrl knows under this number */
  rcu_aux_read_lock();
  const server_config_t *const cfg = acquire_config_snapshot();
  const bool ok = cfg && table_make(&t, cfg);
  rcu_aux_read_unlock();
  if (!ok) {
    if (cfg) table_free(&t);
    atomic_store_explicit(&g_trouble, "out of memory", memory_order_release);
    return false;
  }
  for (unsigned i = 0; !L.fresh && i < t.nfeeds && i < T.nfeeds; i++) if (strcmp(t.feed[i].name, T.feed[i].name) == 0) same |= (uint16_t)(1u << i), t.feed[i].owed = T.feed[i].owed;
  pub_table_t old = T;
  T = t;
  bool up = put(T.said, T.nsaid);
  for (size_t i = 0; i < old.n; i++) {
    const pub_zone_t *const o = &old.zone[i];
    const int vi = view_index(&T, old.view[o->view]);
    pub_zone_t *const z = vi < 0 ? NULL : table_find(&T, (unsigned)vi, o->name);
    const uint16_t known = o->known & same, gone = known & (uint16_t)~(z ? z->feeds : 0);
    for (unsigned k = 0; up && k < T.nfeeds; k++) if (gone >> k & 1) up = say_gone(k, o->name);
    if (!z) continue;
    z->order = o->order;
    z->set = o->set;
    z->known = known & z->feeds;
    z->said = o->said & z->known;
  }
  table_free(&old);
  L.fresh = false;
  for (size_t i = 0; i < T.n; i++) look_later(&T.zone[i]);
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
    *news = now + REPL_NEWS_MS;
    news_read();
  }
  if (on && L.want) {
    on = want_serve();
  } else if (on && T.ndue) {
    pub_zone_t *const z = &T.zone[T.due[--T.ndue]];
    z->due = false;
    on = zone_look(z);
    if (!on) look_later(z);
  } else {
    on = false;
  }
  if (L.over) return;
  rest();
  if (T.ndue == 0 || !on || tick) sets_look();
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
    if (L.in < 0 && !link_take()) continue;
    g_worked = dns_mono_ms();
    while (!L.over && !TEST_THREADS_STOPPING()) step(&news);
    link_close();
  }
  table_free(&T);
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
  if (room) zone_published_hook(published);      /* (before the thread makes its first table: nothing gets lost between the two) */
  if (!room || pthread_create(&t, NULL, repl_thread, NULL) != 0) {
    zone_published_hook(NULL);
    syslog(LOG_WARNING, "[CTRL] (ctrl.feed.incomplete) the thread of the feeds cannot be started: no feed has a complete set until a reload can start it");
    return;
  }
  pthread_detach(t);
  g_started = true;
}
