/*
 * ctrl_feed.c - a feed, its manifest and its changes.  See ctrl_feed.h.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include "ctrl_feed.h"

#define MAKE_PIECE 65536

/* --- the files: 't' a bucket of the last manifest, 'n' what was said since then, 'k' one that is kept ----------------------------------------------------------------------------------- */

static void table_name(const ctrl_feed_t *f, char kind, unsigned k, char out[32]) { snprintf(out, 32, "%c%u.%u", kind, (unsigned)f->number, k); }

static void file_end(ctrl_feed_t *f, char kind, unsigned k, uint32_t octets) {
    char n[32];
    table_name(f, kind, k, n);
    (void)unlinkat(f->files->dir, n, 0);
    f->files->octets -= octets;
}

/* n octets at `at`, which is the end of what counts in the file.  false: they are not there, and what was there before is as it was */
static bool file_put(ctrl_feed_t *f, char kind, unsigned k, uint32_t at, const uint8_t *p, size_t n) {
    char name[32];
    size_t done = 0;
    if (f->files->dir < 0 || !f->files->room(f->files->arg, n)) return false;
    table_name(f, kind, k, name);
    const int fd = openat(f->files->dir, name, O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    while (fd >= 0 && done < n) {
        const ssize_t r = pwrite(fd, p + done, n - done, (off_t)(at + done));
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        done += (size_t)r;
    }
    if (fd >= 0) close(fd);
    if (done == n) f->files->octets += n;
    else if (at == 0) file_end(f, kind, k, 0);
    return done == n;
}

/* CTL_OK; CTL_ERR_BUSY: there is no descriptor for it now; CTL_ERR: it is not there, or not whole */
static int file_get(const ctrl_feed_t *f, char kind, unsigned k, uint8_t *p, size_t n) {
    char name[32];
    size_t done = 0;
    table_name(f, kind, k, name);
    const int fd = openat(f->files->dir, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return errno == EMFILE || errno == ENFILE || errno == ENOMEM ? CTL_ERR_BUSY : CTL_ERR;
    while (done < n) {
        const ssize_t r = pread(fd, p + done, n - done, (off_t)done);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        done += (size_t)r;
    }
    close(fd);
    return done == n ? CTL_OK : CTL_ERR;
}

/* The octets of a bucket, good until the next call.  NULL: *rc says it, as file_get(); no memory: CTL_ERR_BUSY */
static const uint8_t *bucket_octets(ctrl_feed_t *f, unsigned k, int *rc) {
    const feed_bucket_t *const b = &f->bucket[k];
    *rc = CTL_OK;
    if (b->b) return b->b;
    if (f->cached == k + 1) return f->cache;
    free(f->cache);
    f->cached = 0;
    f->cache = malloc(b->len);
    *rc = f->cache ? file_get(f, 't', k, f->cache, b->len) : CTL_ERR_BUSY;
    if (*rc != CTL_OK) return NULL;
    f->cached = k + 1;
    return f->cache;
}

/* the entries of a bucket that was made here */
static krm_bucket_t bucket_entries(const uint8_t *p, uint32_t len) { return (krm_bucket_t){ p + KRM_BUCKET_HDR, p + len, ctl_get32(p + 6) }; }

/* --- what is kept for those who fetch a manifest whole -------------------------------------------------------------------------------------------------------------- */

static bool kept_for(const feed_peer_t *p, uint64_t born, uint64_t gone) { return p->fills && born <= p->fills && p->fills < gone; }

static void kept_free(ctrl_feed_t *f, feed_kept_t **at) {
    feed_kept_t *const k = *at;
    *at = k->next;
    if (k->b) f->files->kept -= k->len;
    else file_end(f, 'k', k->file, k->len);
    free(k->b);
    free(k);
}

/* The next manifest does not have this root or bucket any more: is it part of one that somebody fetches?  Without room it is not kept: then that peer has to begin again */
static void keep(ctrl_feed_t *f, bool root, const uint8_t id[KRM_ID_LEN], const uint8_t *p, uint32_t len, uint64_t born) {
    unsigned i = 0;
    while (i < f->npeers && !kept_for(&f->peers[i], born, f->made + 1)) i++;
    feed_kept_t *const k = i < f->npeers ? calloc(1, sizeof(*k)) : NULL;
    if (!k) return;
    *k = (feed_kept_t){ .next = f->kept, .root = root, .len = len, .file = ++f->kepts, .born = born, .gone = f->made + 1 };
    memcpy(k->id, id, KRM_ID_LEN);
    if (root || f->held + len <= FEED_MEM || !file_put(f, 'k', k->file, 0, p, len)) {       /* (a root is small) */
        if (f->files->kept + len > FEED_KEEP || !(k->b = malloc(len))) {
            free(k);
            return;
        }
        memcpy(k->b, p, len);
        f->files->kept += len;
    }
    f->kept = k;
}

static const feed_kept_t *kept_find(const ctrl_feed_t *f, const char *peer, bool root, const uint8_t id[KRM_ID_LEN]) {
    const feed_peer_t *p = f->peers;
    while (p < f->peers + f->npeers && strcmp(p->name, peer) != 0) p++;
    if (p == f->peers + f->npeers || !p->fills) return NULL;
    for (const feed_kept_t *k = f->kept; k; k = k->next) if (k->root == root && kept_for(p, k->born, k->gone) && memcmp(k->id, id, KRM_ID_LEN) == 0) return k;
    return NULL;
}

/* --- a feed --------------------------------------------------------------------------------------------------------------------------------------------------------- */

bool feed_start(ctrl_feed_t *f, const char *name, uint64_t def, feed_files_t *files) {
    memset(f, 0, sizeof(*f));
    f->files = files;
    f->def = def;
    f->number = ++files->feeds;
    f->bucket = calloc(KRM_BUCKETS, sizeof(*f->bucket));
    f->work = calloc(1, sizeof(*f->work));
    f->log = calloc(FEED_LOG, sizeof(*f->log));
    f->used = true;
    f->until = CTL_WHEN_NEVER;
    snprintf(f->name, sizeof(f->name), "%s", name);
    if (f->bucket && f->work && f->log) return true;
    feed_free(f);
    return false;
}

void feed_free(ctrl_feed_t *f) {
    for (unsigned i = 0; f->bucket && i < KRM_BUCKETS; i++) {
        const feed_bucket_t *const b = &f->bucket[i];
        if (b->len && !b->b) file_end(f, 't', i, b->len);
        if (b->nfile) file_end(f, 'n', i, b->nfile);
        free(b->b);
        free(b->news);
    }
    for (unsigned i = 0; f->log && i < FEED_LOG; i++) free(f->log[i].e);
    while (f->kept) kept_free(f, &f->kept);
    free(f->bucket);
    free(f->work);
    free(f->log);
    free(f->root);
    free(f->peers);
    free(f->cache);
    free(f->large);
    memset(f, 0, sizeof(*f));
}

static const feed_peer_t *peer_of(const ctrl_feed_t *f, const char *peer) {
    for (unsigned i = 0; i < f->npeers; i++) if (strcmp(f->peers[i].name, peer) == 0) return &f->peers[i];
    return NULL;
}

bool feed_peers(ctrl_feed_t *f, const ctl_kcr_t *frame) {
    feed_peer_t *const p = calloc((size_t)frame->npeers + 1, sizeof(*p));
    if (!p) return false;
    for (unsigned i = 0; i < frame->npeers; i++) {
        ctl_kcr_peer(frame, i, p[i].name);
        const feed_peer_t *const was = peer_of(f, p[i].name);
        if (was) p[i] = *was;
        else p[i].fresh = true;
    }
    free(f->peers);
    f->peers = p;
    f->npeers = frame->npeers;
    f->look = true;
    return true;
}

bool feed_has_peer(const ctrl_feed_t *f, const char *peer) { return peer_of(f, peer) != NULL; }

void feed_heard(ctrl_feed_t *f, const char *peer, const uint8_t has[KRM_ID_LEN], uint64_t mono) {
    for (unsigned i = 0; i < f->npeers; i++) {
        feed_peer_t *const p = &f->peers[i];
        if (strcmp(p->name, peer) != 0) continue;
        p->asked = mono;
        memcpy(p->has, has, KRM_ID_LEN);
        if (f->have && memcmp(has, f->id, KRM_ID_LEN) == 0) p->right = mono;
    }
}

void feed_named(ctrl_feed_t *f, const char *peer, bool whole, uint64_t mono) {
    for (feed_peer_t *p = f->peers; p < f->peers + f->npeers; p++) {
        if (strcmp(p->name, peer) != 0) continue;
        f->look = f->look || p->fills;
        p->fills = whole ? f->made : 0;
        p->until = mono + FEED_BEGIN;
    }
}

void feed_fetches(ctrl_feed_t *f, const char *peer, bool root, uint64_t mono) {
    for (feed_peer_t *p = f->peers; p < f->peers + f->npeers; p++) {
        if (strcmp(p->name, peer) != 0) continue;
        if (root && !p->fills) p->fills = f->made;
        if (p->fills) p->until = mono + FEED_NEXT;
    }
}

uint64_t feed_look(ctrl_feed_t *f, uint64_t mono) {
    uint64_t next = UINT64_MAX;
    for (feed_peer_t *p = f->peers; p < f->peers + f->npeers; p++) {
        if (p->fills && mono >= p->until) p->fills = 0, f->look = true;
        if (p->fills && f->kept && p->until < next) next = p->until;
    }
    for (feed_kept_t **k = &f->kept; f->look && *k;) {
        unsigned i = 0;
        while (i < f->npeers && !kept_for(&f->peers[i], (*k)->born, (*k)->gone)) i++;
        if (i < f->npeers) k = &(*k)->next;
        else kept_free(f, k);
    }
    f->look = false;
    return next;
}

bool feed_serves(const ctrl_feed_t *f, const char *peer) {
    const feed_peer_t *const p = f->have && !f->unsaid ? peer_of(f, peer) : NULL;
    return p && !p->fresh;
}

bool feed_served(const ctrl_feed_t *f, const char *peer, uint64_t at) { return feed_serves(f, peer) && peer_of(f, peer)->since < at; }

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
    f->open = true;
    if (b->nlen >= FEED_PIECE && f->held > FEED_MEM && file_put(f, 'n', (unsigned)k, b->nfile, b->news, b->nlen)) {
        b->nfile += b->nlen;
        f->held -= b->nlen;
        b->nlen = 0;
    }
    if (b->ncap - b->nlen < FEED_CHANGE_MAX) {
        const uint32_t cap = b->ncap ? b->ncap * 2 : 2 * FEED_CHANGE_MAX;
        uint8_t *const p = realloc(b->news, cap);
        if (!p) return false;
        b->news = p;
        b->ncap = cap;
    }
    const size_t n = feed_change_put(b->news + b->nlen, &e);
    b->nlen += (uint32_t)n;
    f->held += n;
    return true;
}

/* --- the log of the changes --------------------------------------------------------------------------------------------------------------------------------- */

static bool log_put(ctrl_feed_t *f, const uint8_t *p, size_t n, bool mark) {
    uint8_t *const e = malloc(n);
    if (!e) return false;
    memcpy(e, p, n);
    feed_log_t *const l = &f->log[f->log_at];
    free(l->e);
    *l = (feed_log_t){ .e = e, .len = (uint16_t)n, .mark = mark, .until = mark ? f->until : CTL_WHEN_NEVER };
    f->log_at = (f->log_at + 1) % FEED_LOG;
    if (f->log_n < FEED_LOG) f->log_n++;
    f->logged++;
    return true;
}

static const feed_log_t *log_back(const ctrl_feed_t *f, unsigned back) { return &f->log[(f->log_at + FEED_LOG - 1 - back) % FEED_LOG]; }

bool feed_changes(const ctrl_feed_t *f, const char *peer, const uint8_t from[KRM_ID_LEN], uint8_t *out, size_t cap, size_t *len, uint8_t to[KRM_ID_LEN], uint32_t *left, ctl_when_t *until) {
    const feed_peer_t *const p = peer_of(f, peer);
    unsigned back = 0;
    uint32_t behind = 0;                         /* changes since `to` */
    size_t n = 0;
    bool full = false;
    while (back < f->log_n && !(log_back(f, back)->mark && memcmp(log_back(f, back)->e, from, KRM_ID_LEN) == 0)) back++;
    if (back == f->log_n || !p || f->logged - back < p->logged) return false;      /* (one that was taken out and is back knows ids of before, and does not hear what there was meanwhile) */
    *len = *left = 0;
    *until = CTL_WHEN_NEVER;
    memcpy(to, from, KRM_ID_LEN);
    while (back-- > 0) {
        const feed_log_t *const l = log_back(f, back);
        if (l->mark && !full) {                  /* what came until here is whole */
            *len = n;
            memcpy(to, l->e, KRM_ID_LEN);
            behind = 0;
        } else if (l->mark) {
            if (!*left) *until = l->until;       /* (the manifest that came after `to`) */
            *left = behind;                      /* (what comes behind the last mark is of a manifest that is being made) */
        } else {
            behind++;
            full = full || cap - n < l->len;
            if (full) continue;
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

/* the last word on a zone that no batch could hold: is it still that version? */
static void large_look(ctrl_feed_t *f, krm_entry_t *e) {
    for (unsigned i = 0; i < f->nlarge; i++) {
        const feed_large_t *const l = &f->large[i];
        if (l->name_len != e->name_len || memcmp(l->name, e->name, l->name_len) != 0) continue;
        if (e->state == KRM_UNAVAILABLE) return;                             /* (as the last manifest has it; or the server, and then the same version can come back) */
        if (e->state == KRM_PRESENT && memcmp(l->id, e->id, KRM_ID_LEN) == 0) *e = (krm_entry_t){ .name = e->name, .name_len = e->name_len, .state = KRM_UNAVAILABLE };
        else f->large[i] = f->large[--f->nlarge];
        return;
    }
}

/* The old bucket and what was said since: the last word on each name counts.  The entries that stay are moved to the front of out; *n: how many */
static bool items_merge(ctrl_feed_t *f, item_t *v, uint32_t *n, krm_entry_t *out) {
    uint32_t kept = 0;
    for (uint32_t i = 0, last; i < *n; i = last + 1) {
        for (last = i; last + 1 < *n && same_name(&v[last + 1].e, &v[i].e);) last++;
        const krm_entry_t was = v[i].e;
        krm_entry_t *const now = &v[last].e;
        large_look(f, now);
        if (v[i].seq == 0 && now->state == FEED_GONE && f->files->left) f->files->left(f->files->arg, f->number, now->name, now->name_len);
        if ((v[i].seq == 0 ? !same(&was, now) : now->state != FEED_GONE) && !change_log(f, now)) return false;
        if (now->state != FEED_GONE) out[kept++] = *now;
    }
    *n = kept;
    return true;
}

/* It takes the place of the one before: in memory, or in its file */
static void bucket_put(ctrl_feed_t *f, unsigned k, uint8_t *b, uint32_t len, const uint8_t id[KRM_ID_LEN]) {
    feed_bucket_t *const at = &f->bucket[k];
    if (at->len && (!b || memcmp(id, f->work->id[k], KRM_ID_LEN) != 0)) {
        int rc;
        const uint8_t *const old = bucket_octets(f, k, &rc);               /* (it was read a moment ago) */
        if (old) keep(f, false, f->work->id[k], old, at->len, at->born);
        at->born = f->made + 1;
    } else if (!at->len) {
        at->born = f->made + 1;
    }
    if (f->cached == k + 1) f->cached = 0;
    if (at->b) f->held -= at->len;
    else if (at->len) file_end(f, 't', k, at->len);
    free(at->b);
    at->b = b;
    at->len = len;
    if (!b) return;
    if (f->held + len > FEED_MEM && file_put(f, 't', k, 0, b, len)) {
        free(b);
        at->b = NULL;
    } else {
        f->held += len;
    }
}

/* CTL_OK; CTL_ERR_LIMIT: it has more zones than a bucket can hold.  Unless it is CTL_OK, what was said stays, and the call can be made again */
static int bucket_make(ctrl_feed_t *f, unsigned k) {
    feed_bucket_t *const b = &f->bucket[k];
    krm_bucket_t it = { NULL, NULL, 0 };
    const char *why;
    uint8_t id[KRM_ID_LEN] = { 0 };
    uint32_t n = 0, seq = 0;
    size_t len = 0;
    int rc = CTL_OK;
    const uint8_t *const old = b->len ? bucket_octets(f, k, &rc) : NULL;
    if (rc != CTL_OK) return rc;
    if (old && !krm_bucket_open(&it, k, old, b->len, &why)) return CTL_ERR;
    if (old && !b->b && (!krm_bucket_id(old, b->len, id) || memcmp(id, f->work->id[k], sizeof(id)) != 0)) return CTL_ERR;      /* (the disk has given something else back) */
    const size_t said = (size_t)b->nfile + b->nlen;
    const size_t most = (size_t)it.left + said / 2 + 1;                  /* (the shortest change has 2 octets: the root zone, unavailable or gone) */
    const size_t cap = KRM_BUCKET_HDR + (size_t)b->len + said;
    item_t *const v = calloc(most, sizeof(*v));
    krm_entry_t *const e = calloc(most, sizeof(*e));
    uint8_t *out = malloc(cap), *const all = b->nfile ? malloc(said) : b->news;
    rc = v && e && out && (all || !said) ? CTL_OK : CTL_ERR;
    if (rc == CTL_OK && b->nfile) {
        rc = file_get(f, 'n', k, all, b->nfile);
        if (b->nlen) memcpy(all + b->nfile, b->news, b->nlen);
    }
    bool ok = rc == CTL_OK;
    while (ok && krm_bucket_next(&it, &v[n].e)) n++;
    for (size_t at = 0, l; ok && at < said; n++, at += l) {
        l = feed_change_get(all + at, said - at, &v[n].e);
        v[n].seq = ++seq;
        ok = l > 0;
    }
    if (ok) qsort(v, n, sizeof(*v), item_cmp);
    ok = ok && items_merge(f, v, &n, e);
    size_t octets = KRM_BUCKET_HDR;
    for (uint32_t i = 0; ok && i < n; i++) octets += e[i].name_len + 1u + (e[i].state == KRM_PRESENT ? 12u + KRM_ID_LEN : 0);
    if (ok && octets > KRM_BUCKET_MAX) {
        rc = CTL_ERR_LIMIT;
        ok = false;
    }
    ok = ok && (n == 0 || (krm_bucket_encode(k, e, n, out, cap, &len, &why) && krm_bucket_id(out, len, id)));
    free(v);
    free(e);
    if (b->nfile) free(all);
    if (!ok || n == 0) {
        free(out);
        out = NULL;
    }
    if (!ok) return rc == CTL_OK ? CTL_ERR : rc;
    if (b->nfile) file_end(f, 'n', k, b->nfile);
    f->held -= b->nlen;
    free(b->news);
    b->news = NULL;
    b->nlen = b->ncap = b->nfile = 0;
    b->again = false;
    bucket_put(f, k, out, n ? (uint32_t)len : 0, id);
    krm_root_set(f->work, k, id);
    if (n == 0) f->work->used[k >> 3] &= (uint8_t)~(1u << (7 - (k & 7)));
    return CTL_OK;
}

/* The set does not fit: there is no manifest any more, because the buckets that were made already are not those of the last one.  What was said of the others stays for the next set, and nobody
 * can ask for changes over this gap */
static void make_unfit(ctrl_feed_t *f) {
    f->making = f->admit = f->have = false;
    f->unfit = true;
    for (unsigned i = 0; i < FEED_LOG; i++) free(f->log[i].e);
    memset(f->log, 0, FEED_LOG * sizeof(*f->log));
    f->log_at = f->log_n = 0;
}

static void make_again(ctrl_feed_t *f) {
    f->making = true;
    f->open = f->redo = false;
    f->next = 0;
}

void feed_whole(ctrl_feed_t *f) {
    make_again(f);
    f->admit = true;
}

/* as feed_find(), also while f->making */
static int entry_find(ctrl_feed_t *f, const uint8_t *name, size_t name_len, krm_entry_t *e) {
    int rc = CTL_OK;
    const int k = krm_bucket_of(name, name_len);
    const uint8_t *const p = k >= 0 && f->bucket[k].len ? bucket_octets(f, (unsigned)k, &rc) : NULL;
    if (!p) return rc;                           /* (CTL_OK is 0: the bucket is empty) */
    krm_bucket_t it = bucket_entries(p, f->bucket[k].len);
    while (krm_bucket_next(&it, e)) if (e->name_len == name_len && memcmp(e->name, name, name_len) == 0) return 1;
    return 0;
}
int feed_find(ctrl_feed_t *f, const uint8_t *name, size_t name_len, krm_entry_t *e) { return f->making ? CTL_ERR_BUSY : entry_find(f, name, name_len, e); }

bool feed_large(ctrl_feed_t *f, const uint8_t *name, size_t name_len, const uint8_t id[KRM_ID_LEN]) {
    const int k = krm_bucket_of(name, name_len);
    unsigned i = 0;
    krm_entry_t e;
    if (entry_find(f, name, name_len, &e) <= 0 || e.state != KRM_PRESENT || memcmp(e.id, id, KRM_ID_LEN) != 0) return true;      /* (there is another version, or none; or it cannot be read now: it is noted at the next try) */
    while (i < f->nlarge && !(f->large[i].name_len == name_len && memcmp(f->large[i].name, name, name_len) == 0)) i++;
    feed_large_t *const l = i < f->nlarge ? f->large : realloc(f->large, (f->nlarge + 1) * sizeof(*l));
    if (!l) return false;
    f->large = l;
    if (i == f->nlarge) f->nlarge++;
    l[i].name_len = (uint8_t)name_len;
    memcpy(l[i].name, name, name_len);
    memcpy(l[i].id, id, KRM_ID_LEN);
    f->bucket[k].again = f->redo = true;
    return true;
}

void feed_redo(ctrl_feed_t *f) { if (f->redo && !f->open && !f->making) make_again(f); }

int feed_make(ctrl_feed_t *f, bool *changed) {
    size_t done = 0;
    uint8_t id[KRM_ID_LEN];
    *changed = false;
    for (; f->next < KRM_BUCKETS && done < MAKE_PIECE; f->next++) {
        const feed_bucket_t *const b = &f->bucket[f->next];
        if (!b->nlen && !b->nfile && !b->again) continue;
        done += (size_t)b->len + b->nfile + b->nlen;
        const int rc = bucket_make(f, f->next);
        if (rc == CTL_ERR_LIMIT) {
            make_unfit(f);
            return CTL_OK;
        }
        if (rc != CTL_OK) return rc;
    }
    if (f->next < KRM_BUCKETS) return CTL_OK;
    uint8_t *const root = malloc(KRM_ROOT_MAX);
    const size_t len = root ? krm_root_encode(f->work, root) : 0;
    if (!root || !krm_manifest_id(root, len, id)) {
        free(root);
        return CTL_ERR;
    }
    f->making = f->unfit = false;
    *changed = !f->have || memcmp(id, f->id, KRM_ID_LEN) != 0;
    if (*changed) {
        if (f->have) keep(f, true, f->id, f->root, (uint32_t)f->root_len, f->made);
        f->made++;
        free(f->root);
        f->root = root;
        f->root_len = len;
        f->have = true;
        memcpy(f->id, id, KRM_ID_LEN);
        if (!log_put(f, id, KRM_ID_LEN, true)) return CTL_ERR;
    } else {
        free(root);
    }
    f->until = CTL_WHEN_NEVER;
    for (unsigned i = 0; f->admit && i < f->npeers; i++) {
        feed_peer_t *const p = &f->peers[i];
        if (!p->fresh) continue;
        p->fresh = false;
        p->since = ++f->files->clock;
        p->logged = f->logged;                   /* (the last entry is the mark of this manifest) */
    }
    f->admit = false;
    return CTL_OK;
}

static int bucket_no(const ctrl_feed_t *f, const uint8_t id[KRM_ID_LEN]) {
    for (unsigned i = 0; i < KRM_BUCKETS && !f->making; i++) if (krm_root_has(f->work, i) && memcmp(f->work->id[i], id, KRM_ID_LEN) == 0) return (int)i;
    return -1;
}

uint32_t feed_bucket_len(const ctrl_feed_t *f, const char *peer, const uint8_t id[KRM_ID_LEN]) {
    const int no = bucket_no(f, id);
    const feed_kept_t *const k = no < 0 ? kept_find(f, peer, false, id) : NULL;
    return no >= 0 ? f->bucket[no].len : k ? k->len : 0;
}

const uint8_t *feed_bucket(ctrl_feed_t *f, const char *peer, const uint8_t id[KRM_ID_LEN], uint32_t *len, int *rc) {
    const int no = bucket_no(f, id);
    *rc = f->making ? CTL_ERR_BUSY : 0;
    if (no >= 0) {
        *len = f->bucket[no].len;
        return bucket_octets(f, (unsigned)no, rc);
    }
    const feed_kept_t *const k = *rc == 0 ? kept_find(f, peer, false, id) : NULL;
    if (!k) return NULL;
    *len = k->len;
    if (k->b) return k->b;
    free(f->cache);
    f->cached = 0;
    f->cache = malloc(k->len);
    *rc = f->cache ? file_get(f, 'k', k->file, f->cache, k->len) : CTL_ERR_BUSY;
    return *rc == CTL_OK ? f->cache : NULL;
}

const uint8_t *feed_root(const ctrl_feed_t *f, const char *peer, const uint8_t id[KRM_ID_LEN], uint32_t *len) {
    const bool now = f->have && memcmp(f->id, id, KRM_ID_LEN) == 0;
    const feed_kept_t *const k = now ? NULL : kept_find(f, peer, true, id);
    *len = now ? (uint32_t)f->root_len : k ? k->len : 0;
    return now ? f->root : k ? k->b : NULL;
}
