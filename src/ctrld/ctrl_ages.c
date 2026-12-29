/*
 * ctrl_ages.c - the zones that are older than their feed.  See ctrl_ages.h.
 */
#include <stdlib.h>
#include <string.h>

#include "ctrl_ages.h"

#define AGE_FRONT 9                                  /* what stands in front of a name */

void ages_free(ages_t *a) {
    free(a->b);
    free(a->at);
    memset(a, 0, sizeof(*a));
}

size_t ages_octets(const ages_t *a) { return a->cap + a->max * sizeof(*a->at); }

const uint8_t *ages_name(const ages_t *a, size_t i, size_t *len) {
    const uint8_t *const e = a->b + a->at[i];
    *len = e[8];
    return e + AGE_FRONT;
}
static ctl_when_t ages_when(const ages_t *a, size_t i) { return (ctl_when_t)ctl_get64(a->b + a->at[i]); }

/* The order of KRM1 (docs/krs1-spec.md 8.1): by the octets, and a name that is the beginning of another one comes first */
static int ages_cmp(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen) {
    const int c = memcmp(a, b, alen < blen ? alen : blen);
    return c ? c : (alen > blen) - (alen < blen);
}

static bool ages_room(ages_t *a, size_t more) {
    if (a->cap - a->len < more) {
        const size_t cap = a->cap ? a->cap * 2 : 1024;           /* (more is less than that) */
        uint8_t *const b = realloc(a->b, cap);
        if (!b) return false;
        a->b = b;
        a->cap = cap;
    }
    if (a->n == a->max) {
        const size_t max = a->max ? a->max * 2 : 32;
        size_t *const at = realloc(a->at, max * sizeof(*at));
        if (!at) return false;
        a->at = at;
        a->max = max;
    }
    return true;
}

static bool ages_put(ages_t *a, const uint8_t *name, size_t len, ctl_when_t when) {
    if (!ages_room(a, AGE_FRONT + len)) return false;
    uint8_t *const e = a->b + a->len;
    ctl_put64(e, (uint64_t)when);
    e[8] = (uint8_t)len;
    memcpy(e + AGE_FRONT, name, len);
    a->at[a->n++] = a->len;
    a->len += AGE_FRONT + len;
    return true;
}

int ages_add(ages_t *a, const uint8_t *name, size_t len, ctl_when_t when) {
    if (a->n) {
        size_t l;
        const uint8_t *const last = ages_name(a, a->n - 1, &l);
        if (ages_cmp(last, l, name, len) >= 0) return 0;
    }
    return ages_put(a, name, len, when) ? 1 : -1;
}

size_t ages_behind(const ages_t *a, const uint8_t *name, size_t len) {
    size_t lo = 0, hi = a->n;
    while (lo < hi) {
        const size_t m = lo + (hi - lo) / 2;
        size_t l;
        const uint8_t *const p = ages_name(a, m, &l);
        if (ages_cmp(p, l, name, len) <= 0) lo = m + 1;
        else hi = m;
    }
    return lo;
}

bool ages_find(const ages_t *a, const uint8_t *name, size_t len, ctl_when_t *when) {
    const size_t i = ages_behind(a, name, len);
    size_t l;
    if (i == 0) return false;
    const uint8_t *const p = ages_name(a, i - 1, &l);
    if (l != len || memcmp(p, name, len) != 0) return false;
    *when = ages_when(a, i - 1);
    return true;
}

int ages_read(ages_t *a, const uint8_t *p, size_t len, int64_t asked) {
    for (size_t at = 0; at < len;) {
        size_t n = 0;
        while (n < len - at && n < AGES_NAME_MAX && p[at + n]) n += 1u + p[at + n];
        n++;
        if (n > AGES_NAME_MAX || len - at < n + 4 || !ctl_zone_name_ok(p + at, n)) return 0;
        const uint32_t age = ctl_get32(p + at + n);
        if (age == CTL_AGE_NONE) return 0;
        const int r = ages_add(a, p + at, n, ctl_when(asked, age));
        if (r <= 0) return r;
        at += n + 4;
    }
    return 1;
}

size_t ages_write(const ages_t *a, size_t *i, int64_t now, uint8_t *out, size_t cap) {
    size_t o = 0, l;
    for (; *i < a->n; ++*i) {
        const uint8_t *const p = ages_name(a, *i, &l);
        if (cap - o < l + 4) break;
        memcpy(out + o, p, l);
        ctl_put32(out + o + l, ctl_age(now, ages_when(a, *i)));
        o += l + 4;
    }
    return o;
}

bool ages_say(ages_news_t *w, const uint8_t *name, size_t len, ctl_when_t when) { return ages_put(&w->said, name, len, when); }

typedef struct { const uint8_t *e; size_t no; } word_t;
static int ages_word_cmp(const void *pa, const void *pb) {
    const word_t *const a = pa, *const b = pb;
    const int c = ages_cmp(a->e + AGE_FRONT, a->e[8], b->e + AGE_FRONT, b->e[8]);
    return c ? c : (a->no > b->no) - (a->no < b->no);
}

bool ages_merge(const ages_t *was, ages_news_t *w, ages_t *out) {
    const ages_t *const s = &w->said;
    word_t *const v = malloc((s->n + 1) * sizeof(*v));
    size_t i = 0, k = 0;
    bool ok = v != NULL;
    memset(out, 0, sizeof(*out));
    for (size_t j = 0; ok && j < s->n; j++) v[j] = (word_t){ s->b + s->at[j], j };
    if (ok) qsort(v, s->n, sizeof(*v), ages_word_cmp);
    while (ok && (i < was->n || k < s->n)) {
        size_t l = 0;
        const uint8_t *const p = i < was->n ? ages_name(was, i, &l) : NULL;
        const int c = !p ? 1 : k == s->n ? -1 : ages_cmp(p, l, v[k].e + AGE_FRONT, v[k].e[8]);
        if (c < 0) {
            ok = ages_put(out, p, l, ages_when(was, i++));
            continue;
        }
        if (c == 0) i++;
        while (k + 1 < s->n && ages_cmp(v[k].e + AGE_FRONT, v[k].e[8], v[k + 1].e + AGE_FRONT, v[k + 1].e[8]) == 0) k++;          /* the last word */
        const ctl_when_t when = (ctl_when_t)ctl_get64(v[k].e);
        ok = when == CTL_WHEN_NEVER || ages_put(out, v[k].e + AGE_FRONT, v[k].e[8], when);
        k++;
    }
    free(v);
    if (ok) ages_free(&w->said);
    else ages_free(out);
    return ok;
}
