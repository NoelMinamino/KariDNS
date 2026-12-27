/*
 * ctrl_feed.c - a feed, its manifest and its changes.  See ctrl_feed.h.
 */
#include <stdio.h>
#include <stdlib.h>

#include "ctrl_feed.h"

#define MAKE_PIECE 65536

bool feed_start(ctrl_feed_t *f, const char *name) {
    memset(f, 0, sizeof(*f));
    f->bucket = calloc(KRM_BUCKETS, sizeof(*f->bucket));
    f->work = calloc(1, sizeof(*f->work));
    f->log = calloc(FEED_LOG, sizeof(*f->log));
    f->used = true;
    snprintf(f->name, sizeof(f->name), "%s", name);
    if (f->bucket && f->work && f->log) return true;
    feed_free(f);
    return false;
}

void feed_free(ctrl_feed_t *f) {
    for (unsigned i = 0; f->bucket && i < KRM_BUCKETS; i++) {
        free(f->bucket[i].b);
        free(f->bucket[i].news);
    }
    for (unsigned i = 0; f->log && i < FEED_LOG; i++) free(f->log[i].e);
    free(f->bucket);
    free(f->work);
    free(f->log);
    free(f->root);
    free(f->peers);
    memset(f, 0, sizeof(*f));
}

bool feed_peers(ctrl_feed_t *f, const ctl_kcr_t *frame) {
    char (*const p)[CTL_NAME_LEN] = calloc((size_t)frame->npeers + 1, CTL_NAME_LEN);
    if (!p) return false;
    for (unsigned i = 0; i < frame->npeers; i++) ctl_kcr_peer(frame, i, p[i]);
    free(f->peers);
    f->peers = p;
    f->npeers = frame->npeers;
    return true;
}

bool feed_has_peer(const ctrl_feed_t *f, const char *peer) {
    for (unsigned i = 0; i < f->npeers; i++) if (strcmp(f->peers[i], peer) == 0) return true;
    return false;
}

/* --- a change --------------------------------------------------------------------------------------------------------------------------------------------- */

size_t feed_change_put(uint8_t out[FEED_CHANGE_MAX], const krm_entry_t *e) {
    size_t n = e->name_len;
    memcpy(out, e->name, n);
    out[n++] = e->state;
    if (e->state != KRM_PRESENT) return n;
    ctl_put32(out + n, e->serial);
    ctl_put64(out + n + 4, e->size);
    memcpy(out + n + 12, e->id, KRM_ID_LEN);
    return n + 12 + KRM_ID_LEN;
}

size_t feed_change_get(const uint8_t *p, size_t avail, krm_entry_t *e) {
    size_t n = 0;
    memset(e, 0, sizeof(*e));
    while (n < avail && n < 255 && p[n] && p[n] <= 63) n += 1u + p[n];
    if (n >= avail || n >= 255 || p[n]) return 0;
    if (++n == avail || p[n] > FEED_GONE) return 0;
    e->name = p;
    e->name_len = (uint16_t)n;
    e->state = p[n++];
    if (e->state != KRM_PRESENT) return n;
    if (avail - n < 12 + KRM_ID_LEN) return 0;
    e->serial = ctl_get32(p + n);
    e->size = ctl_get64(p + n + 4);
    memcpy(e->id, p + n + 12, KRM_ID_LEN);
    return n + 12 + KRM_ID_LEN;
}

bool feed_say(ctrl_feed_t *f, const uint8_t *name, uint16_t name_len, uint8_t state, uint32_t serial, uint64_t size, const uint8_t *id) {
    krm_entry_t e = { .name = name, .name_len = name_len, .state = state, .serial = serial, .size = size };
    const int k = krm_bucket_of(name, name_len);
    if (k < 0) return false;
    feed_bucket_t *const b = &f->bucket[k];
    if (state == KRM_PRESENT) memcpy(e.id, id, KRM_ID_LEN);
    if (b->ncap - b->nlen < FEED_CHANGE_MAX) {
        const uint32_t cap = b->ncap ? b->ncap * 2 : 2 * FEED_CHANGE_MAX;
        uint8_t *const p = realloc(b->news, cap);
        if (!p) return false;
        b->news = p;
        b->ncap = cap;
    }
    b->nlen += (uint32_t)feed_change_put(b->news + b->nlen, &e);
    return true;
}

/* --- the log of the changes --------------------------------------------------------------------------------------------------------------------------------- */

static bool log_put(ctrl_feed_t *f, const uint8_t *p, size_t n, bool mark) {
    uint8_t *const e = malloc(n);
    if (!e) return false;
    memcpy(e, p, n);
    feed_log_t *const l = &f->log[f->log_at];
    free(l->e);
    *l = (feed_log_t){ .e = e, .len = (uint16_t)n, .mark = mark };
    f->log_at = (f->log_at + 1) % FEED_LOG;
    if (f->log_n < FEED_LOG) f->log_n++;
    return true;
}

static const feed_log_t *log_back(const ctrl_feed_t *f, unsigned back) { return &f->log[(f->log_at + FEED_LOG - 1 - back) % FEED_LOG]; }

bool feed_changes(const ctrl_feed_t *f, const uint8_t from[KRM_ID_LEN], uint8_t *out, size_t cap, size_t *len, uint8_t to[KRM_ID_LEN]) {
    unsigned back = 0;
    size_t n = 0;
    while (back < f->log_n && !(log_back(f, back)->mark && memcmp(log_back(f, back)->e, from, KRM_ID_LEN) == 0)) back++;
    if (back == f->log_n) return false;
    *len = 0;
    memcpy(to, from, KRM_ID_LEN);
    while (back-- > 0) {
        const feed_log_t *const l = log_back(f, back);
        if (l->mark) {                           /* what came until here is whole */
            *len = n;
            memcpy(to, l->e, KRM_ID_LEN);
        } else {
            if (cap - n < l->len) break;
            memcpy(out + n, l->e, l->len);
            n += l->len;
        }
    }
    return *len > 0 || memcmp(f->id, from, KRM_ID_LEN) == 0;      /* (else one step alone is more than an answer holds) */
}

/* --- the manifest ------------------------------------------------------------------------------------------------------------------------------------------------ */

typedef struct {
    krm_entry_t e;
    uint32_t seq;                                /* 0: of the old bucket */
} item_t;

static int item_cmp(const void *pa, const void *pb) {
    const item_t *const a = pa, *const b = pb;
    const int c = memcmp(a->e.name, b->e.name, a->e.name_len < b->e.name_len ? a->e.name_len : b->e.name_len);
    if (c) return c;
    if (a->e.name_len != b->e.name_len) return a->e.name_len < b->e.name_len ? -1 : 1;
    return a->seq < b->seq ? -1 : a->seq > b->seq;
}

static bool same(const krm_entry_t *a, const krm_entry_t *b) { return a->state == b->state && a->serial == b->serial && a->size == b->size && memcmp(a->id, b->id, KRM_ID_LEN) == 0; }
static bool same_name(const krm_entry_t *a, const krm_entry_t *b) { return a->name_len == b->name_len && memcmp(a->name, b->name, a->name_len) == 0; }

static bool change_log(ctrl_feed_t *f, const krm_entry_t *e) {
    uint8_t b[FEED_CHANGE_MAX];
    return !f->have || log_put(f, b, feed_change_put(b, e), false);      /* (before the first manifest there is nobody who could ask) */
}

/* The old bucket and what was said since: the last word on each name counts.  The entries that stay are moved to the front of out; *n: how many */
static bool items_merge(ctrl_feed_t *f, const item_t *v, uint32_t *n, krm_entry_t *out) {
    uint32_t kept = 0;
    for (uint32_t i = 0, last; i < *n; i = last + 1) {
        for (last = i; last + 1 < *n && same_name(&v[last + 1].e, &v[i].e);) last++;
        const krm_entry_t *const now = &v[last].e;
        if ((v[i].seq == 0 ? !same(&v[i].e, now) : now->state != FEED_GONE) && !change_log(f, now)) return false;
        if (now->state != FEED_GONE) out[kept++] = *now;
    }
    *n = kept;
    return true;
}

static bool bucket_make(ctrl_feed_t *f, unsigned k) {
    feed_bucket_t *const b = &f->bucket[k];
    krm_bucket_t it = { NULL, NULL, 0 };
    const char *why;
    uint8_t id[KRM_ID_LEN] = { 0 };
    uint32_t n = 0, seq = 0;
    size_t len = 0;
    if (b->len && !krm_bucket_open(&it, k, b->b, b->len, &why)) return false;
    const size_t most = (size_t)it.left + b->nlen / 2 + 1;               /* (the shortest change has 2 octets: the root zone, unavailable or gone) */
    const size_t cap = KRM_BUCKET_HDR + (size_t)b->len + b->nlen;
    item_t *const v = calloc(most, sizeof(*v));
    krm_entry_t *const e = calloc(most, sizeof(*e));
    uint8_t *out = malloc(cap);
    bool ok = v && e && out;
    while (ok && krm_bucket_next(&it, &v[n].e)) n++;
    for (size_t at = 0; ok && at < b->nlen; n++) {
        at += feed_change_get(b->news + at, b->nlen - at, &v[n].e);
        v[n].seq = ++seq;
    }
    if (ok) qsort(v, n, sizeof(*v), item_cmp);
    ok = ok && items_merge(f, v, &n, e) && (n == 0 || (krm_bucket_encode(k, e, n, out, cap, &len, &why) && krm_bucket_id(out, len, id)));
    free(v);
    free(e);
    if (!ok || n == 0) {
        free(out);
        out = NULL;
    }
    if (!ok) return false;
    free(b->b);
    free(b->news);
    *b = (feed_bucket_t){ .b = out, .len = (uint32_t)len };
    krm_root_set(f->work, k, id);
    if (n == 0) f->work->used[k >> 3] &= (uint8_t)~(1u << (7 - (k & 7)));
    return true;
}

void feed_whole(ctrl_feed_t *f) {
    f->making = true;
    f->next = 0;
}

int feed_make(ctrl_feed_t *f, bool *changed) {
    size_t done = 0;
    uint8_t id[KRM_ID_LEN];
    *changed = false;
    for (; f->next < KRM_BUCKETS && done < MAKE_PIECE; f->next++) {
        const feed_bucket_t *const b = &f->bucket[f->next];
        if (!b->nlen) continue;
        done += (size_t)b->len + b->nlen;
        if (!bucket_make(f, f->next)) return CTL_ERR;
    }
    if (f->next < KRM_BUCKETS) return CTL_OK;
    uint8_t *const root = malloc(KRM_ROOT_MAX);
    const size_t len = root ? krm_root_encode(f->work, root) : 0;
    if (!root || !krm_manifest_id(root, len, id)) {
        free(root);
        return CTL_ERR;
    }
    f->making = false;
    *changed = !f->have || memcmp(id, f->id, KRM_ID_LEN) != 0;
    if (!*changed) {
        free(root);
        return CTL_OK;
    }
    free(f->root);
    f->root = root;
    f->root_len = len;
    f->have = true;
    memcpy(f->id, id, KRM_ID_LEN);
    return log_put(f, id, KRM_ID_LEN, true) ? CTL_OK : CTL_ERR;
}

bool feed_find(const ctrl_feed_t *f, const uint8_t *name, size_t name_len, krm_entry_t *e) {
    const int k = krm_bucket_of(name, name_len);
    krm_bucket_t it;
    const char *why;
    if (k < 0 || !f->bucket[k].len || !krm_bucket_open(&it, (unsigned)k, f->bucket[k].b, f->bucket[k].len, &why)) return false;
    while (krm_bucket_next(&it, e)) if (e->name_len == name_len && memcmp(e->name, name, name_len) == 0) return true;
    return false;
}

const feed_bucket_t *feed_bucket(const ctrl_feed_t *f, const uint8_t id[KRM_ID_LEN]) {
    for (unsigned i = 0; i < KRM_BUCKETS; i++) if (krm_root_has(f->work, i) && memcmp(f->work->id[i], id, KRM_ID_LEN) == 0) return &f->bucket[i];
    return NULL;
}
