/*
 * ctrl_ages.c - the zones that are older than their feed.  See ctrl_ages.h.
 */
#include <stdlib.h>
#include <string.h>

#include "ctrl_ages.h"

#define AGE_FRONT 9                              /* what stands in front of a name */
#define AGE_ROOM (sizeof(((ages_piece_t *)0)->b))

static void piece_free(ages_piece_t *p) { if (p && --p->refs == 0) free(p); }

void ages_free(ages_t *a) {
    for (size_t i = 0; i < a->np; i++) piece_free(a->p[i]);
    free(a->p);
    memset(a, 0, sizeof(*a));
}

size_t ages_octets(const ages_t *a) {
    size_t o = a->max * sizeof(*a->p);
    for (size_t i = 0; i < a->np; i++) if (a->p[i]) o += AGES_PIECE / a->p[i]->refs;
    return o;
}

bool ages_copy(const ages_t *a, ages_t *out) {
    memset(out, 0, sizeof(*out));
    if (a->np == 0) return true;
    if (!(out->p = malloc(a->np * sizeof(*out->p)))) return false;
    for (size_t i = 0; i < a->np; i++) (out->p[i] = a->p[i])->refs++;
    out->np = out->max = a->np;
    out->n = a->n;
    return true;
}

/* === the entries of a piece ============================================================================================================================================ */

static size_t entry_octets(const uint8_t *e) { return AGE_FRONT + (size_t)e[8]; }
static ctl_when_t entry_when(const uint8_t *e) { return (ctl_when_t)ctl_get64(e); }

/* The order of KRM1 (docs/krs1-spec.md 8.1): by the octets, and a name that is the beginning of another one comes first */
static int ages_cmp(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen) {
    const int c = memcmp(a, b, alen < blen ? alen : blen);
    return c ? c : (alen > blen) - (alen < blen);
}

/* An entry at `at`, where there is room for it */
static void entry_put(ages_piece_t *p, uint32_t at, const uint8_t *name, size_t len, ctl_when_t when) {
    uint8_t *const e = p->b + at;
    memmove(e + AGE_FRONT + len, e, p->len - at);
    ctl_put64(e, (uint64_t)when);
    e[8] = (uint8_t)len;
    memcpy(e + AGE_FRONT, name, len);
    p->last = at == p->len ? at : p->last + (uint32_t)(AGE_FRONT + len);
    p->len += (uint32_t)(AGE_FRONT + len);
    p->n++;
}

static void piece_last(ages_piece_t *p) {
    for (uint32_t at = 0; at < p->len; at += (uint32_t)entry_octets(p->b + at)) p->last = at;
}

/* === the pieces of a list ================================================================================================================================================ */

/* a new piece, as number i */
static ages_piece_t *piece_new(ages_t *a, size_t i) {
    if (a->np == a->max) {
        const size_t max = a->max ? a->max + a->max / 2 + 8 : 8;
        ages_piece_t **const p = realloc(a->p, max * sizeof(*p));
        if (!p) return NULL;
        a->p = p;
        a->max = max;
    }
    ages_piece_t *const p = malloc(sizeof(*p));
    if (!p) return NULL;
    p->refs = 1;
    p->len = p->n = p->last = 0;
    memmove(a->p + i + 1, a->p + i, (a->np++ - i) * sizeof(*a->p));
    return a->p[i] = p;
}

/* piece i, which no other list has.  NULL: no memory */
static ages_piece_t *piece_own(ages_t *a, size_t i) {
    ages_piece_t *const p = a->p[i];
    if (p->refs == 1) return p;
    ages_piece_t *const own = malloc(sizeof(*own));
    if (!own) return NULL;
    memcpy(own, p, offsetof(ages_piece_t, b) + p->len);
    own->refs = 1;
    p->refs--;
    return a->p[i] = own;
}

static void piece_out(ages_t *a, size_t i) {
    piece_free(a->p[i]);
    memmove(a->p + i, a->p + i + 1, (--a->np - i) * sizeof(*a->p));
}

/* behind the last one, whatever its name is */
static bool append(ages_t *a, const uint8_t *name, size_t len, ctl_when_t when) {
    const bool room = a->np && AGE_ROOM - a->p[a->np - 1]->len >= AGE_FRONT + len;
    ages_piece_t *const p = room ? piece_own(a, a->np - 1) : piece_new(a, a->np);
    if (!p) return false;
    entry_put(p, p->len, name, len, when);
    a->n++;
    return true;
}

const uint8_t *ages_last(const ages_t *a, size_t *len) {
    const ages_piece_t *const p = a->p[a->np - 1];
    *len = p->b[p->last + 8];
    return p->b + p->last + AGE_FRONT;
}

int ages_add(ages_t *a, const uint8_t *name, size_t len, ctl_when_t when) {
    size_t l;
    if (a->n) {
        const uint8_t *const last = ages_last(a, &l);
        if (ages_cmp(last, l, name, len) >= 0) return 0;
    }
    return append(a, name, len, when) ? 1 : -1;
}

/* The piece that has this name, or would have it: the last one that does not begin behind it */
static size_t piece_of(const ages_t *a, const uint8_t *name, size_t len) {
    size_t lo = 0, hi = a->np;
    while (lo < hi) {
        const size_t m = lo + (hi - lo) / 2;
        const uint8_t *const e = a->p[m]->b;
        if (ages_cmp(e + AGE_FRONT, e[8], name, len) <= 0) lo = m + 1;
        else hi = m;
    }
    return lo ? lo - 1 : 0;
}

/* The first entry of the piece that is not in front of this name; *is: it has this name */
static uint32_t entry_of(const ages_piece_t *p, const uint8_t *name, size_t len, bool *is) {
    uint32_t at = 0;
    *is = false;
    while (at < p->len) {
        const uint8_t *const e = p->b + at;
        const int c = ages_cmp(e + AGE_FRONT, e[8], name, len);
        *is = c == 0;
        if (c >= 0) break;
        at += (uint32_t)entry_octets(e);
    }
    return at;
}

ages_at_t ages_behind(const ages_t *a, const uint8_t *name, size_t len) {
    ages_at_t i = { 0, 0 };
    bool is;
    if (!a->np) return i;
    i.piece = piece_of(a, name, len);
    i.at = entry_of(a->p[i.piece], name, len, &is);
    if (is) i.at += (uint32_t)entry_octets(a->p[i.piece]->b + i.at);
    if (i.at == a->p[i.piece]->len) i = (ages_at_t){ i.piece + 1, 0 };
    return i;
}

bool ages_find(const ages_t *a, const uint8_t *name, size_t len, ctl_when_t *when) {
    bool is;
    if (!a->np) return false;
    const ages_piece_t *const p = a->p[piece_of(a, name, len)];
    const uint32_t at = entry_of(p, name, len, &is);
    if (is) *when = entry_when(p->b + at);
    return is;
}

bool ages_set(ages_t *a, const uint8_t *name, size_t len, ctl_when_t when) {
    bool is = false;
    size_t i = a->np ? piece_of(a, name, len) : 0;
    uint32_t at = a->np ? entry_of(a->p[i], name, len, &is) : 0;
    ages_piece_t *p;
    if (!is && when == CTL_WHEN_NEVER) return true;
    if (!a->np) return append(a, name, len, when);
    if (is && when != CTL_WHEN_NEVER) {
        if (entry_when(a->p[i]->b + at) == when) return true;
        if (!(p = piece_own(a, i))) return false;
        ctl_put64(p->b + at, (uint64_t)when);
        return true;
    }
    if (is) {                                    /* it goes; and a piece that has become small goes into the next one */
        if (!(p = piece_own(a, i))) return false;
        const uint32_t n = (uint32_t)entry_octets(p->b + at);
        memmove(p->b + at, p->b + at + n, p->len - at - n);
        p->len -= n;
        p->n--;
        a->n--;
        piece_last(p);
        if (p->len == 0) {
            piece_out(a, i);
        } else if (p->len < AGE_ROOM / 4 && i + 1 < a->np && a->p[i + 1]->len < AGE_ROOM / 2) {
            const ages_piece_t *const next = a->p[i + 1];
            memcpy(p->b + p->len, next->b, next->len);
            p->last = p->len + next->last;
            p->len += next->len;
            p->n += next->n;
            piece_out(a, i + 1);
        }
        return true;
    }
    if (AGE_ROOM - a->p[i]->len < AGE_FRONT + len) {
        if (at == a->p[i]->len) {                /* at its end: the piece stays full, as when names come in their order */
            if (!(p = piece_new(a, i + 1))) return false;
            entry_put(p, 0, name, len, when);
            a->n++;
            return true;
        }
        ages_piece_t *const more = piece_new(a, i + 1);
        if (!more) return false;
        if (!(p = piece_own(a, i))) {            /* (an empty one may not stay) */
            piece_out(a, i + 1);
            return false;
        }
        uint32_t cut = 0, n = 0;
        while (cut < p->len / 2) cut += (uint32_t)entry_octets(p->b + cut), n++;
        memcpy(more->b, p->b + cut, more->len = p->len - cut);
        more->n = p->n - n;
        p->len = cut;
        p->n = n;
        piece_last(p);
        piece_last(more);
        if (at > cut) i++, at -= cut;            /* (at the cut: the end of the first half) */
    }
    if (!(p = piece_own(a, i))) return false;
    entry_put(p, at, name, len, when);
    a->n++;
    return true;
}

const uint8_t *ages_next(const ages_t *a, ages_at_t *i, size_t *len, ctl_when_t *when) {
    const ages_piece_t *const p = a->p[i->piece];
    const uint8_t *const e = p->b + i->at;
    *len = e[8];
    *when = entry_when(e);
    i->at += (uint32_t)entry_octets(e);
    if (i->at == p->len) *i = (ages_at_t){ i->piece + 1, 0 };
    return e + AGE_FRONT;
}

/* === as it goes over the line ================================================================================================================================================ */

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

size_t ages_write(const ages_t *a, ages_at_t *i, int64_t now, uint8_t *out, size_t cap, const uint8_t **last, size_t *last_len) {
    size_t o = 0;
    *last = NULL;
    while (!ages_end(a, *i)) {
        ages_at_t next = *i;
        size_t l;
        ctl_when_t when;
        const uint8_t *const p = ages_next(a, &next, &l, &when);
        if (cap - o < l + 4) break;
        memcpy(out + o, p, l);
        ctl_put32(out + o + l, ctl_age(now, when));
        o += l + 4;
        *last = p;
        *last_len = l;
        *i = next;
    }
    return o;
}

/* === what the Backend says ================================================================================================================================================ */

bool ages_say(ages_news_t *w, const uint8_t *name, size_t len, ctl_when_t when) { return append(&w->said, name, len, when); }

void ages_news_free(ages_news_t *w) {
    ages_free(&w->said);
    memset(w, 0, sizeof(*w));
}

bool ages_take(ages_t *a, ages_news_t *w, size_t most) {
    for (; most > 0 && ages_wait(w) > 0; most--) {
        ages_at_t next = w->at;
        size_t len;
        ctl_when_t when;
        const uint8_t *const name = ages_next(&w->said, &next, &len, &when);
        if (!ages_set(a, name, len, when)) return false;
        if (next.piece != w->at.piece) {         /* (it is read) */
            piece_free(w->said.p[w->at.piece]);
            w->said.p[w->at.piece] = NULL;
        }
        w->at = next;
        w->done++;
    }
    if (ages_wait(w) == 0) ages_news_free(w);
    return true;
}
