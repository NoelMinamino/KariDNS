/* dns_repl_manifest.c - see dns_repl_manifest.h */
#include "dns_repl_manifest.h"

#include <stdlib.h>
#include <string.h>

/* a bucket, shared by the manifests that have it; of one thread */
typedef struct {
  unsigned refs;
  uint8_t id[KRM_ID_LEN];
  uint32_t n, len;
  uint32_t *at;                            /* where each entry begins, behind the octets */
  uint8_t buf[];
} bucket_t;

struct repl_manifest_s {
  uint8_t id[KRM_ID_LEN];
  uint64_t count;
  bucket_t *b[KRM_BUCKETS];                /* NULL: it is empty */
};

struct repl_pending_s {
  krm_root_t root;
  repl_manifest_t m;                       /* what has come */
};

static uint64_t g_named;                   /* the entries of all buckets */

#ifdef KARIDNS_UNIT_TEST
int repl_test_fail_alloc;                  /* the n-th allocation from now fails */
static void *t_malloc(size_t n) { return repl_test_fail_alloc > 0 && --repl_test_fail_alloc == 0 ? NULL : malloc(n); }
#define malloc t_malloc
#endif

static bucket_t *bucket_ref(bucket_t *b) {
  if (b) b->refs++;
  return b;
}
static void bucket_unref(bucket_t *b) {
  if (!b || --b->refs) return;
  g_named -= b->n;
  free(b);
}

static repl_rc_t no_memory(const char **why) {
  *why = "out of memory";
  return REPL_NO_MEMORY;
}

/* the entry i */
static void entry_at(const bucket_t *b, uint32_t i, krm_entry_t *e) {
  krm_bucket_t one = { b->buf + b->at[i], b->buf + b->len, 1 };
  (void)krm_bucket_next(&one, e);
}

/* its octets have been opened, so they are right */
static bucket_t *bucket_new(const krm_bucket_t *open, const uint8_t *buf, size_t len, const uint8_t id[KRM_ID_LEN]) {
  const size_t room = (len + 3) & ~(size_t)3;
  bucket_t *const b = malloc(sizeof(*b) + room + open->left * sizeof(uint32_t));
  krm_bucket_t it = *open;
  krm_entry_t e;
  if (!b) return NULL;
  *b = (bucket_t){ .refs = 1, .n = open->left, .len = (uint32_t)len, .at = (uint32_t *)(void *)(b->buf + room) };
  memcpy(b->id, id, KRM_ID_LEN);
  memcpy(b->buf, buf, len);
  for (uint32_t i = 0; krm_bucket_next(&it, &e); i++) b->at[i] = (uint32_t)(e.name - buf);
  g_named += b->n;
  return b;
}

/* ---- a root and its buckets ---- */

static void buckets_drop(repl_manifest_t *m) {
  for (unsigned i = 0; i < KRM_BUCKETS; i++) bucket_unref(m->b[i]);
}

static bucket_t *same(const repl_manifest_t *m, unsigned i, const uint8_t *id) { return m && m->b[i] && memcmp(m->b[i]->id, id, KRM_ID_LEN) == 0 ? m->b[i] : NULL; }

repl_rc_t repl_pending_new(const uint8_t id[KRM_ID_LEN], const uint8_t *root, size_t len, const repl_manifest_t *now, const repl_pending_t *older, repl_pending_t **out, const char **why) {
  uint8_t is[KRM_ID_LEN];
  *out = NULL;
  if (!krm_manifest_id(root, len, is)) return no_memory(why);      /* (the hash function has no memory) */
  if (memcmp(is, id, KRM_ID_LEN) != 0) {
    *why = "the root of a manifest has another id than it was given with";
    return REPL_WRONG;
  }
  repl_pending_t *const p = malloc(sizeof(*p));
  if (!p) return no_memory(why);
  memset(&p->m, 0, sizeof(p->m));
  if (!krm_root_decode(&p->root, root, len, why)) {
    free(p);
    return REPL_WRONG;
  }
  memcpy(p->m.id, id, KRM_ID_LEN);
  for (unsigned i = 0; i < KRM_BUCKETS; i++) {
    if (!krm_root_has(&p->root, i)) continue;
    bucket_t *const b = same(now, i, p->root.id[i]);
    p->m.b[i] = bucket_ref(b ? b : older ? same(&older->m, i, p->root.id[i]) : NULL);
    p->m.count += p->m.b[i] ? p->m.b[i]->n : 0;
  }
  *out = p;
  return REPL_OK;
}

void repl_pending_free(repl_pending_t *p) {
  if (!p) return;
  buckets_drop(&p->m);
  free(p);
}

const uint8_t *repl_pending_id(const repl_pending_t *p) { return p->m.id; }

int repl_pending_missing(const repl_pending_t *p, unsigned from, const uint8_t **id) {
  for (unsigned i = from; i < KRM_BUCKETS; i++) {
    if (!krm_root_has(&p->root, i) || p->m.b[i]) continue;
    *id = p->root.id[i];
    return (int)i;
  }
  return -1;
}

repl_rc_t repl_pending_bucket(repl_pending_t *p, unsigned bucket, const uint8_t *buf, size_t len, uint64_t most, uint64_t all, const char **why) {
  uint8_t is[KRM_ID_LEN];
  krm_bucket_t open;
  if (bucket >= KRM_BUCKETS || !krm_root_has(&p->root, bucket) || p->m.b[bucket]) {
    *why = "a bucket that the manifest does not need";
    return REPL_WRONG;
  }
  if (!krm_bucket_id(buf, len, is)) return no_memory(why);
  if (memcmp(is, p->root.id[bucket], KRM_ID_LEN) != 0) {
    *why = "a bucket has another id than the root of its manifest says";
    return REPL_WRONG;
  }
  if (!krm_bucket_open(&open, bucket, buf, len, why)) return REPL_WRONG;
  *why = "too many zones";
  if (p->m.count + open.left > most) return REPL_MANY;
  if (g_named + open.left > all) return REPL_NO_ROOM;
  p->m.b[bucket] = bucket_new(&open, buf, len, is);
  if (!p->m.b[bucket]) return no_memory(why);
  p->m.count += open.left;
  return REPL_OK;
}

repl_manifest_t *repl_pending_done(repl_pending_t *p) {
  const uint8_t *id;
  if (repl_pending_missing(p, 0, &id) >= 0) return NULL;
  repl_manifest_t *const m = malloc(sizeof(*m));
  if (!m) return NULL;                     /* (tried again: nothing is lost) */
  *m = p->m;
  free(p);
  return m;
}

/* ---- a manifest ---- */

void repl_manifest_free(repl_manifest_t *m) {
  if (!m) return;
  buckets_drop(m);
  free(m);
}

const uint8_t *repl_manifest_id(const repl_manifest_t *m) { return m->id; }
uint64_t repl_manifest_count(const repl_manifest_t *m) { return m->count; }

int repl_manifest_find(const repl_manifest_t *m, const uint8_t *name, size_t len, krm_entry_t *e) {
  const int k = krm_bucket_of(name, len);
  return k < 0 ? -1 : repl_manifest_at(m, (unsigned)k, name, len, e);
}

bool repl_manifest_at(const repl_manifest_t *m, unsigned bucket, const uint8_t *name, size_t len, krm_entry_t *e) {
  krm_entry_t t;
  const bucket_t *const b = m->b[bucket];
  uint32_t lo = 0, hi = b ? b->n : 0;
  while (lo < hi) {
    const uint32_t mid = lo + (hi - lo) / 2;
    entry_at(b, mid, &t);
    int c = memcmp(name, t.name, len < t.name_len ? len : t.name_len);
    if (c == 0) c = len < t.name_len ? -1 : len > t.name_len;
    if (c == 0) {
      if (e) *e = t;
      return true;
    }
    if (c < 0) hi = mid;
    else lo = mid + 1;
  }
  return false;
}

bool repl_manifest_next(const repl_manifest_t *m, repl_cursor_t *c, krm_entry_t *e) {
  for (; c->bucket < KRM_BUCKETS; c->bucket++, c->i = 0) {
    const bucket_t *const b = m->b[c->bucket];
    if (!b || c->i >= b->n) continue;
    entry_at(b, c->i++, e);
    return true;
  }
  return false;
}

/* ---- the decision ---- */

static repl_fate_t go(repl_reason_t *why, repl_reason_t r) {
  *why = r;
  return REPL_GO;
}

repl_fate_t repl_fate(const repl_case_t *c, uint32_t *to, repl_reason_t *why) {
  const repl_voice_t *owner = NULL, *other = NULL;
  bool silent = false, all_spoke = true;
  *to = 0;
  if (c->frozen) return REPL_KEEP;                                          /* 1 */
  if (c->local) return go(why, REPL_GO_LOCAL);                              /* 2 */
  if (c->n == 0) return go(why, REPL_GO_NO_FEED);                           /* 3 */
  for (unsigned i = 0; i < c->n; i++) {
    const repl_voice_t *const v = &c->v[i];
    if (c->owner && v->sub == c->owner) owner = v;
    else if (v->known && v->lists && !other) other = v;
    silent = silent || !v->known;
    all_spoke = all_spoke && v->known && v->spoke;
  }
  if (owner && owner->known && owner->lists) return REPL_KEEP;              /* 4 */
  if (owner && !owner->known && c->data) return REPL_KEEP;                  /* 5 */
  if (other) {                                                              /* 6 */
    *to = other->sub;
    return REPL_HAND_OVER;
  }
  if (owner && !owner->known) return REPL_KEEP;                             /* 7 */
  if (owner && c->young && silent) return REPL_KEEP;                        /* 8 */
  if (owner) return go(why, REPL_GO_NOT_LISTED);                            /* 9 */
  return all_spoke ? go(why, REPL_GO_NOBODY) : REPL_KEEP;                   /* 10, 11 */
}
