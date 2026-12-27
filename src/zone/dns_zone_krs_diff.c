/*
 * dns_zone_krs_diff.c - KRD1: the difference between two versions of a zone, made and applied (docs/krs1-spec.md section 7).
 *
 * Both are a merge of two sorted sequences of records: linear, and without memory for the records.
 */
#include <stdlib.h>
#include <string.h>

#include "dns_zone_krs.h"
#include "dns_zone_krs_int.h"

/* ---- the items between ZONE and the records, kept: the difference has them only when they changed ---- */
typedef struct {
    krs_item_t it;
    char tag[KRS_TAG_MAX];
} head_item_t;
typedef struct {
    head_item_t *v;
    size_t n, cap;
    char *settings;
} head_t;

static void head_free(head_t *h) {
    free(h->v);
    free(h->settings);
}

static bool is_head(krs_kind_t k) { return k == KRS_SETTINGS || k == KRS_LOCATION || k == KRS_LOC_TAG || k == KRS_ECS_TAG; }

/* the head of src; *next is the first item behind it */
static krs_rc_t head_read(krs_src_t *src, head_t *h, krs_item_t *next, const char **why) {
    krs_rc_t rc;
    while ((rc = krs_pull(src, next, why)) == KRS_OK && is_head(next->kind)) {
        head_item_t *v = krs_grow(h->v, &h->cap, h->n + 1, sizeof(*v));
        if (!v) goto oom;
        h->v = v;
        v += h->n++;
        memset(v, 0, sizeof(*v));
        v->it = *next;
        if (next->kind == KRS_SETTINGS) {
            if (!(h->settings = krs_calloc(1, next->u.settings.len))) goto oom;
            memcpy(h->settings, next->u.settings.text, next->u.settings.len);
        } else if (next->kind != KRS_LOCATION) {
            memcpy(v->tag, next->u.range.tag, next->u.range.tag_len);
        }
    }
    /* (the array does not move any more) */
    for (size_t i = 0; i < h->n; i++) {
        krs_item_t *it = &h->v[i].it;
        if (it->kind == KRS_SETTINGS) it->u.settings.text = h->settings;
        else if (it->kind != KRS_LOCATION) it->u.range.tag = h->v[i].tag;
    }
    return rc;
oom:
    *why = "out of memory";
    return KRS_E_INTERNAL;
}

static bool head_same(const head_t *a, const head_t *b) {
    if (a->n != b->n) return false;
    for (size_t i = 0; i < a->n; i++) {
        const krs_item_t *x = &a->v[i].it, *y = &b->v[i].it;
        if (x->kind != y->kind) return false;
        if (x->kind == KRS_SETTINGS) {
            if (x->u.settings.len != y->u.settings.len || memcmp(a->settings, b->settings, x->u.settings.len) != 0) return false;
        } else if (x->kind == KRS_LOCATION) {
            if (memcmp(&x->u.location, &y->u.location, sizeof(x->u.location)) != 0) return false;
        } else if (x->u.range.tag_len != y->u.range.tag_len || memcmp(a->v[i].tag, b->v[i].tag, sizeof(a->v[i].tag)) != 0 ||
                   x->u.range.family != y->u.range.family || x->u.range.bits != y->u.range.bits ||
                   memcmp(x->u.range.addr, y->u.range.addr, sizeof(x->u.range.addr)) != 0) {
            return false;
        }
    }
    return true;
}

static krs_rc_t put(krs_writer_t *w, const krs_item_t *it, const char **why) {
    const krs_rc_t rc = krs_writer_put(w, it);
    if (rc != KRS_OK) *why = krs_writer_why(w);
    return rc;
}

static bool same_apex(const krs_item_t *a, const krs_item_t *b) {
    return a->kind == KRS_ZONE && b->kind == KRS_ZONE && a->u.zone.apex_len == b->u.zone.apex_len &&
           memcmp(a->u.zone.apex, b->u.zone.apex, a->u.zone.apex_len) == 0;
}

/* -1, 0, 1: which of the two records comes first; behind the last one is the END item of its sequence */
static int item_cmp(const krs_item_t *a, const krs_item_t *b) {
    if (a->kind == KRS_END) return b->kind == KRS_END ? 0 : 1;
    return b->kind == KRS_END ? -1 : krs_rec_cmp(&a->u.rec, &b->u.rec);
}

/* nothing may follow the END item that src has given out */
static krs_rc_t src_end(krs_src_t *src, const char **why) {
    krs_item_t it;
    const krs_rc_t rc = krs_pull(src, &it, why);
    return rc == KRS_DONE ? KRS_OK : rc;
}

#define TRY(call) do { if ((rc = (call)) != KRS_OK) goto out; } while (0)

krs_rc_t krs_diff_make(krs_src_t *old_src, krs_src_t *new_src, const uint8_t from[KRS_ID_LEN], const uint8_t to[KRS_ID_LEN],
                       krs_sink_fn sink, void *ud, uint64_t *size, const char **why) {
    head_t ho = { 0 }, hn = { 0 };
    krs_item_t a, b, v;
    krs_rc_t rc;
    krs_writer_t *w = krs_writer_new(true, sink, ud);
    if (!w) {
        *why = "out of memory";
        return KRS_E_INTERNAL;
    }
    TRY(krs_pull(old_src, &a, why));
    TRY(krs_pull(new_src, &b, why));
    if (!same_apex(&a, &b)) {
        *why = "the two versions are of different zones";
        rc = KRS_E_MISMATCH;
        goto out;
    }
    TRY(put(w, &b, why));
    TRY(head_read(old_src, &ho, &a, why));
    TRY(head_read(new_src, &hn, &b, why));
    const bool same = head_same(&ho, &hn);
    memset(&v, 0, sizeof(v));
    v.kind = KRS_VERSIONS;
    memcpy(v.u.versions.from, from, KRS_ID_LEN);
    memcpy(v.u.versions.to, to, KRS_ID_LEN);
    v.u.versions.flags = same ? 0 : KRS_VF_HEAD;
    TRY(put(w, &v, why));
    for (size_t i = 0; !same && i < hn.n; i++) TRY(put(w, &hn.v[i].it, why));
    while (a.kind != KRS_END || b.kind != KRS_END) {
        const int c = item_cmp(&a, &b);
        const bool changed = c != 0 || !krs_rec_same(&a.u.rec, &b.u.rec);
        if (c <= 0 && changed) {
            a.kind = KRS_DELETE;
            TRY(put(w, &a, why));
        }
        if (c >= 0 && changed) TRY(put(w, &b, why));
        if (c <= 0) TRY(krs_pull(old_src, &a, why));
        if (c >= 0) TRY(krs_pull(new_src, &b, why));
    }
    TRY(put(w, &b, why));                          /* (the writer fills in the counts) */
    TRY(src_end(old_src, why));
    TRY(src_end(new_src, why));
    if ((rc = krs_writer_finish(w, NULL, size)) != KRS_OK) *why = krs_writer_why(w);
out:
    head_free(&ho);
    head_free(&hn);
    krs_writer_free(w);
    return rc;
}

krs_rc_t krs_diff_apply(krs_src_t *old_src, krs_src_t *diff_src, krs_writer_t *w, uint8_t id[KRS_ID_LEN], const char **why) {
    krs_item_t a, d;
    krs_rc_t rc;
    uint8_t to[KRS_ID_LEN];
    TRY(krs_pull(old_src, &a, why));
    TRY(krs_pull(diff_src, &d, why));
    if (!same_apex(&a, &d)) {
        *why = "the difference is of another zone";
        return KRS_E_MISMATCH;
    }
    TRY(put(w, &a, why));
    TRY(krs_pull(diff_src, &d, why));
    if (d.kind != KRS_VERSIONS) {
        *why = "not a difference";
        return KRS_E_MISMATCH;
    }
    memcpy(to, d.u.versions.to, KRS_ID_LEN);
    const bool new_head = (d.u.versions.flags & KRS_VF_HEAD) != 0;
    TRY(krs_pull(diff_src, &d, why));
    while (is_head(d.kind)) {
        TRY(put(w, &d, why));
        TRY(krs_pull(diff_src, &d, why));
    }
    TRY(krs_pull(old_src, &a, why));
    while (is_head(a.kind)) {
        if (!new_head) TRY(put(w, &a, why));
        TRY(krs_pull(old_src, &a, why));
    }
    while (a.kind != KRS_END || d.kind != KRS_END) {
        const int c = item_cmp(&a, &d);
        const bool removes = d.kind == KRS_DELETE;
        if (c == 0 ? !removes : c > 0 && removes) {
            *why = c == 0 ? "the difference adds a record that is there" : "the difference removes a record that is not there";
            return KRS_E_MISMATCH;
        }
        if (c == 0 && !krs_rec_same(&a.u.rec, &d.u.rec)) {
            *why = "the difference removes a record that has another TTL, other letters or another place here";
            return KRS_E_MISMATCH;
        }
        if (c < 0) TRY(put(w, &a, why));
        else if (c > 0) TRY(put(w, &d, why));
        if (c <= 0) TRY(krs_pull(old_src, &a, why));
        if (c >= 0) TRY(krs_pull(diff_src, &d, why));
    }
    TRY(put(w, &a, why));
    TRY(src_end(old_src, why));
    TRY(src_end(diff_src, why));
    if ((rc = krs_writer_finish(w, id, NULL)) != KRS_OK) {
        *why = krs_writer_why(w);
    } else if (memcmp(id, to, KRS_ID_LEN) != 0) {
        *why = "the result does not have the content id that the difference names";
        rc = KRS_E_MISMATCH;
    }
out:
    return rc;
}
