/* dns_repl_manifest.c - see dns_repl_manifest.h */
#include "dns_repl_manifest.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

/* a bucket, shared by the manifests that have it.  One thread makes them all; whoever has the last reference to a manifest frees it, with those that no other one has */
typedef struct {
  _Atomic unsigned refs;
  uint8_t id[KRM_ID_LEN];
  uint32_t n, len;
  uint32_t *at;                            /* where each entry begins, behind the octets */
  uint8_t buf[];
} bucket_t;

struct repl_manifest_s {
  _Atomic unsigned refs;                   /* (the only thing that changes) */
  uint8_t id[KRM_ID_LEN];
  uint64_t count;
  bucket_t *b[KRM_BUCKETS];                /* NULL: it is empty */
};

struct repl_pending_s {
  krm_root_t root;
  repl_manifest_t m;                       /* what has come */
};

static _Atomic uint64_t g_named;           /* the entries of all buckets */

#ifdef KARIDNS_UNIT_TEST
_Atomic int repl_test_fail_alloc;                  /* the n-th allocation from now fails */
static void *t_malloc(size_t n) { return repl_test_fail_alloc > 0 && --repl_test_fail_alloc == 0 ? NULL : malloc(n); }
#define malloc t_malloc
#endif

static bucket_t *bucket_ref(bucket_t *b) {
  if (b) atomic_fetch_add_explicit(&b->refs, 1, memory_order_relaxed);
  return b;
}
static void bucket_unref(bucket_t *b) {
  if (!b || atomic_fetch_sub_explicit(&b->refs, 1, memory_order_acq_rel) != 1) return;
  atomic_fetch_sub_explicit(&g_named, b->n, memory_order_relaxed);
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
  atomic_init(&b->refs, 1);
  b->n = open->left;
  b->len = (uint32_t)len;
  b->at = (uint32_t *)(void *)(b->buf + room);
  memcpy(b->id, id, KRM_ID_LEN);
  memcpy(b->buf, buf, len);
  for (uint32_t i = 0; krm_bucket_next(&it, &e); i++) b->at[i] = (uint32_t)(e.name - buf);
  atomic_fetch_add_explicit(&g_named, b->n, memory_order_relaxed);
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
  memcpy(m, &p->m, sizeof(*m));
  atomic_init(&m->refs, 1);
  free(p);
  return m;
}

/* ---- a manifest out of the one in force and what has changed ---- */

#define GONE 2u                            /* the state of a change, beside those of KRM1: the zone has left the feed */
#define ENTRY_REST (4 + 8 + KRM_ID_LEN)
typedef struct {
  krm_entry_t e;                           /* e.state can be GONE */
  int bucket;
  uint32_t nth;
} change_t;

static size_t entry_octets(const krm_entry_t *e) { return e->name_len + 1u + (e->state == KRM_PRESENT ? ENTRY_REST : 0); }

/* The change at p; its octets, 0: malformed */
static size_t change_get(const uint8_t *p, size_t avail, krm_entry_t *e) {
  size_t n = 0;
  memset(e, 0, sizeof(*e));
  while (n < avail && n < 255 && p[n] && p[n] <= 63) n += 1u + p[n];
  if (n >= avail || n >= 255 || p[n]) return 0;
  if (++n == avail || p[n] > GONE) return 0;
  e->name = p;
  e->name_len = (uint16_t)n;
  e->state = p[n++];
  if (e->state != KRM_PRESENT) return n;
  if (avail - n < ENTRY_REST) return 0;
  for (int i = 0; i < 4; i++) e->serial = e->serial << 8 | p[n++];
  for (int i = 0; i < 8; i++) e->size = e->size << 8 | p[n++];
  memcpy(e->id, p + n, KRM_ID_LEN);
  return n + KRM_ID_LEN;
}

static int name_cmp(const krm_entry_t *a, const krm_entry_t *b) {
  const int c = memcmp(a->name, b->name, a->name_len < b->name_len ? a->name_len : b->name_len);
  return c ? c : (int)a->name_len - (int)b->name_len;
}

static int change_cmp(const void *pa, const void *pb) {
  const change_t *const a = pa, *const b = pb;
  if (a->bucket != b->bucket) return a->bucket < b->bucket ? -1 : 1;
  const int c = name_cmp(&a->e, &b->e);
  return c ? c : a->nth < b->nth ? -1 : 1;
}

/* The changes in the order of the buckets, one for each name.  *n is their number */
static repl_rc_t changes_read(const uint8_t *zones, size_t len, change_t **out, size_t *n, const char **why) {
  size_t k = 0, kept = 0;
  krm_entry_t e;
  for (size_t at = 0, l; at < len; at += l, k++) {
    if ((l = change_get(zones + at, len - at, &e)) == 0) {
      *why = "a malformed change";
      return REPL_WRONG;
    }
  }
  change_t *const c = malloc((k + 1) * sizeof(*c));
  if (!c) return no_memory(why);
  k = 0;
  for (size_t at = 0; at < len; k++) {
    at += change_get(zones + at, len - at, &c[k].e);
    for (size_t i = 0; i < c[k].e.name_len; i++) {      /* (a length is 63 at most, so it is no letter) */
      if (c[k].e.name[i] < 'A' || c[k].e.name[i] > 'Z') continue;
      free(c);
      *why = "a change of a name with capital letters";
      return REPL_WRONG;
    }
    c[k].nth = (uint32_t)k;
    c[k].bucket = krm_bucket_of(c[k].e.name, c[k].e.name_len);
    if (c[k].bucket >= 0) continue;
    free(c);
    return no_memory(why);                 /* (the name is one: the hash function has failed) */
  }
  qsort(c, k, sizeof(*c), change_cmp);
  for (size_t i = 0; i < k; i++) if (i + 1 == k || c[i].bucket != c[i + 1].bucket || name_cmp(&c[i].e, &c[i + 1].e) != 0) c[kept++] = c[i];
  *out = c;
  *n = kept;
  return REPL_OK;
}

/* The next zone of the bucket as it will be: from the old one, or a change in its place.  false: that were all */
typedef struct { krm_bucket_t old; krm_entry_t e; bool has; const change_t *c, *end; } merge_t;
static merge_t merge_begin(const bucket_t *b, const change_t *c, const change_t *end) {
  merge_t m = { .c = c, .end = end };
  if (b) m.old = (krm_bucket_t){ b->buf + KRM_BUCKET_HDR, b->buf + b->len, b->n };
  m.has = krm_bucket_next(&m.old, &m.e);
  return m;
}
static bool merge_next(merge_t *m, krm_entry_t *e) {
  for (;;) {
    const int c = m->c == m->end ? -1 : m->has ? name_cmp(&m->e, &m->c->e) : 1;
    if (c < 0 && !m->has) return false;
    if (c < 0) *e = m->e;
    if (c <= 0) m->has = krm_bucket_next(&m->old, &m->e);
    if (c < 0) return true;
    *e = m->c++->e;
    if (e->state != GONE) return true;
  }
}

/* The bucket k as it will be, at *out; NULL: it is empty */
static repl_rc_t bucket_changed(unsigned k, const bucket_t *old, const change_t *c, const change_t *end, uint32_t n, size_t octets, bucket_t **out, const char **why) {
  merge_t m = merge_begin(old, c, end);
  uint8_t id[KRM_ID_LEN];
  size_t len = 0;
  *out = NULL;
  if (n == 0) return REPL_OK;
  krm_entry_t *const e = malloc(n * sizeof(*e));
  uint8_t *const buf = malloc(octets);
  for (uint32_t i = 0; e && i < n; i++) (void)merge_next(&m, &e[i]);
  /* (what the encoder looks at is right by now, so it can only fail when the hash function does) */
  if (e && buf && krm_bucket_encode(k, e, n, buf, octets, &len, why) && krm_bucket_id(buf, len, id)) {
    const krm_bucket_t open = { buf + KRM_BUCKET_HDR, buf + len, n };
    *out = bucket_new(&open, buf, len, id);
  }
  free(e);
  free(buf);
  return *out ? REPL_OK : no_memory(why);
}

repl_rc_t repl_manifest_changed(const repl_manifest_t *now, const uint8_t id[KRM_ID_LEN], const uint8_t *zones, size_t len, uint64_t most, uint64_t all, repl_manifest_t **out, const char **why) {
  struct { size_t from, to, octets; uint32_t n; } part[KRM_BUCKETS];      /* of the changes, for each bucket; and what it will be */
  size_t n = 0, octets = 0;
  uint64_t named = 0;
  change_t *c;
  *out = NULL;
  repl_rc_t rc = changes_read(zones, len, &c, &n, why);
  if (rc != REPL_OK) return rc;
  uint64_t count = now->count;
  memset(part, 0, sizeof(part));
  for (size_t i = 0, j; i < n; i = j) {
    const int k = c[i].bucket;
    for (j = i + 1; j < n && c[j].bucket == k; j++) { }
    part[k].from = i;
    part[k].to = j;
    merge_t m = merge_begin(now->b[k], c + i, c + j);
    size_t l = KRM_BUCKET_HDR;
    for (krm_entry_t e; merge_next(&m, &e); part[k].n++) l += entry_octets(&e);
    part[k].octets = l;
    count = count - (now->b[k] ? now->b[k]->n : 0) + part[k].n;
    named += part[k].n;
    octets += part[k].n ? l : 0;
    if (l > KRM_BUCKET_MAX) octets = REPL_CHANGED_MAX + 1u;      /* (no manifest has such a bucket: whoever sent it does not either) */
  }
  *why = "too many zones, or too many of them changed";
  if (count > most) rc = REPL_MANY;
  else if (octets > REPL_CHANGED_MAX || g_named + named > all) rc = REPL_NO_ROOM;
  krm_root_t *const root = rc == REPL_OK ? malloc(sizeof(*root)) : NULL;
  uint8_t *const buf = root ? malloc(KRM_ROOT_MAX) : NULL, is[KRM_ID_LEN];
  repl_manifest_t *const m = buf ? malloc(sizeof(*m)) : NULL;
  if (rc == REPL_OK && !m) rc = no_memory(why);
  if (m) {
    memset(root, 0, sizeof(*root));
    memset(m, 0, sizeof(*m));
    atomic_init(&m->refs, 1);
    m->count = count;
    memcpy(m->id, id, KRM_ID_LEN);
    for (unsigned k = 0; k < KRM_BUCKETS && rc == REPL_OK; k++) {
      if (part[k].from == part[k].to) m->b[k] = bucket_ref(now->b[k]);
      else rc = bucket_changed(k, now->b[k], c + part[k].from, c + part[k].to, part[k].n, part[k].octets, &m->b[k], why);
      if (m->b[k]) krm_root_set(root, k, m->b[k]->id);
    }
    if (rc == REPL_OK && !krm_manifest_id(buf, krm_root_encode(root, buf), is)) rc = no_memory(why);
    if (rc == REPL_OK && memcmp(is, id, KRM_ID_LEN) != 0) {
      *why = "the changes of a manifest lead to another one than they say";
      rc = REPL_WRONG;
    }
  }
  free(root);
  free(buf);
  free(c);
  if (rc == REPL_OK) *out = m;
  else repl_manifest_free(m);
  return rc;
}

/* ---- a manifest ---- */

repl_manifest_t *repl_manifest_ref(repl_manifest_t *m) {
  if (m) atomic_fetch_add_explicit(&m->refs, 1, memory_order_relaxed);
  return m;
}
void repl_manifest_free(repl_manifest_t *m) {
  if (!m || atomic_fetch_sub_explicit(&m->refs, 1, memory_order_acq_rel) != 1) return;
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
