/*
 * ctl_reasm.c - reassembly of handshake messages (docs/kdctl1-spec.md 7.1, 8.2).  See ctl_reasm.h.
 */
#include "ctl_reasm.h"

_Static_assert(sizeof(ctl_slot_t) <= 9344, "8.2 counts 9,344 bytes per slot");
_Static_assert(CTL_FRAG_MAX <= 8, "ctl_slot_t.have has one bit per fragment");

void ctl_reasm_init(ctl_reasm_t *r, uint64_t seed) {
    memset(r, 0, sizeof(*r));
    r->rng = seed ? seed : 1;
}

/* xorshift64*; which slot goes is no secret worth more (8.2) */
static unsigned pick(ctl_reasm_t *r, unsigned n) {
    r->rng ^= r->rng >> 12;
    r->rng ^= r->rng << 25;
    r->rng ^= r->rng >> 27;
    return (unsigned)(((r->rng * 0x2545F4914F6CDD1DULL) >> 32) * n >> 32);
}

static bool same_loc(const ctl_slot_t *s, const uint8_t *locator) { return memcmp(s->locator, locator, CTL_LOCATOR_LEN) == 0; }

enum group { G_ENROLL, G_SOURCE, G_LOCATOR };

static bool in_group(const ctl_slot_t *s, enum group g, const ctl_addr_t *src, const uint8_t *locator) {
    if (!s->type) return false;
    if (g == G_ENROLL) return s->type == CTL_EN1;
    return same_loc(s, locator) && (g == G_LOCATOR || ctl_addr_same_source(&s->src, src));
}

/* a random slot of the group when it has reached its cap */
static ctl_slot_t *group_victim(ctl_reasm_t *r, enum group g, unsigned cap, const ctl_addr_t *src, const uint8_t *locator) {
    unsigned n = 0;
    for (int i = 0; i < CTL_SLOTS; i++) n += in_group(&r->slot[i], g, src, locator);
    if (n < cap) return NULL;
    unsigned k = pick(r, n);
    ctl_slot_t *s = r->slot;
    while (!in_group(s, g, src, locator) || k-- > 0) s++;
    return s;
}

/* the table is full: a random slot of the locator with the most slots, or of all of these if several have the same number.  The one slot of
 * a genuine peer is safe as long as any other locator has two. */
static ctl_slot_t *full_victim(ctl_reasm_t *r) {
    uint8_t cnt[CTL_SLOTS];
    unsigned most = 0, n = 0;
    for (int i = 0; i < CTL_SLOTS; i++) {
        cnt[i] = (uint8_t)ctl_reasm_used(r, r->slot[i].locator);
        if (cnt[i] > most) {
            most = cnt[i];
            n = 0;
        }
        n += cnt[i] == most;
    }
    unsigned k = pick(r, n), i = 0;
    while (cnt[i] != most || k-- > 0) i++;
    return &r->slot[i];
}

static ctl_slot_t *slot_new(ctl_reasm_t *r, const ctl_addr_t *src, const ctl_frag_t *f) {
    ctl_slot_t *v = NULL;
    if (f->type == CTL_EN1) {
        v = group_victim(r, G_ENROLL, CTL_SLOTS_ENROLL, src, f->locator);
    } else {
        v = group_victim(r, G_SOURCE, CTL_SLOTS_SOURCE, src, f->locator);
        if (!v) v = group_victim(r, G_LOCATOR, CTL_SLOTS_LOCATOR, src, f->locator);
    }
    for (int i = 0; !v && i < CTL_SLOTS; i++) if (!r->slot[i].type) return &r->slot[i];
    r->evicted++;
    return v ? v : full_victim(r);
}

int ctl_reasm_add(ctl_reasm_t *r, uint64_t mono, const ctl_addr_t *src, const ctl_addr_t *dst, const ctl_frag_t *f, const uint8_t **body) {
    ctl_slot_t *s = NULL;
    for (int i = 0; i < CTL_SLOTS; i++) {
        ctl_slot_t *x = &r->slot[i];
        if (!x->type) continue;
        if (mono > x->started && mono - x->started >= CTL_SLOT_TTL) {
            x->type = 0;
            r->expired++;
        } else if (x->type == f->type && same_loc(x, f->locator) && memcmp(x->hs_id, f->hs_id, CTL_HSID_LEN) == 0 && ctl_addr_eq(&x->src, src) && ctl_addr_eq(&x->dst, dst)) {
            s = x;
        }
    }
    if (s) {
        if (s->ts != f->timestamp) return CTL_ERR;
        if (s->have & (1u << f->index)) return 0;                        /* the first one stays, nothing is compared (8.2) */
    } else {
        s = slot_new(r, src, f);
        s->src = *src;
        s->dst = *dst;
        s->ts = f->timestamp;
        s->started = mono;
        memcpy(s->locator, f->locator, CTL_LOCATOR_LEN);
        memcpy(s->hs_id, f->hs_id, CTL_HSID_LEN);
        s->type = f->type;
        s->have = 0;
    }
    memcpy(s->body + (size_t)f->index * CTL_FRAG_PAYLOAD, f->data, f->data_len);
    s->have |= (uint8_t)(1u << f->index);
    if (s->have != (1u << f->count) - 1) return 0;
    s->type = 0;
    *body = s->body;
    return 1;
}

void ctl_reasm_drop(ctl_reasm_t *r, const uint8_t *locator, uint64_t ts) {
    for (int i = 0; i < CTL_SLOTS; i++) if (r->slot[i].type && same_loc(&r->slot[i], locator) && r->slot[i].ts <= ts) r->slot[i].type = 0;
}

unsigned ctl_reasm_used(const ctl_reasm_t *r, const uint8_t *locator) {
    unsigned n = 0;
    for (int i = 0; i < CTL_SLOTS; i++) n += r->slot[i].type && (!locator || same_loc(&r->slot[i], locator));
    return n;
}

/* --- candidates ------------------------------------------------------------------------------------------------------------------------ */

#define PAIR_TAIL (CTL_OFF_REST - CTL_FRAG_PAYLOAD)      /* (ct, x_R) is all of fragment 0 and this much of fragment 1 */

void ctl_cand_init(ctl_cand_t *c, uint8_t type) {
    memset(c, 0, offsetof(ctl_cand_t, data));
    c->type = type;
    c->count = (uint8_t)ctl_frag_count(type);
}

bool ctl_cand_add(ctl_cand_t *c, const ctl_frag_t *f) {
    const unsigned p = f->index;
    if (f->type != c->type || p >= c->count) return false;
    for (unsigned i = 0; i < c->n[p]; i++) if (memcmp(c->data[p][i], f->data, f->data_len) == 0) return false;
    if (c->n[p] == CTL_CANDS) {
        c->dropped++;
        return false;
    }
    memcpy(c->data[p][c->n[p]], f->data, f->data_len);
    c->n[p]++;
    c->active = true;
    for (unsigned i = 0; i < c->count; i++) if (!c->n[i]) c->active = false;
    memset(c->idx, 0, sizeof(c->idx));
    c->fix = (uint8_t)p;
    c->idx[p] = (uint8_t)(c->n[p] - 1);
    return true;
}

static unsigned pair_of(const ctl_cand_t *c) {
    unsigned k = 0;                                                      /* the first fragment 1 with the same share */
    while (memcmp(c->data[1][k], c->data[1][c->idx[1]], PAIR_TAIL) != 0) k++;
    return c->idx[0] * CTL_CANDS + k;
}

bool ctl_cand_next(ctl_cand_t *c, uint8_t *body, unsigned *pair) {
    while (c->active && c->combos < CTL_COMBOS_MAX) {
        const unsigned p = pair_of(c);
        const bool use = !(c->bad_pairs & (1u << p));
        if (use) for (unsigned i = 0; i < c->count; i++) {
            const size_t off = (size_t)i * CTL_FRAG_PAYLOAD, left = ctl_body_len(c->type) - off;
            memcpy(body + off, c->data[i][c->idx[i]], left < CTL_FRAG_PAYLOAD ? left : CTL_FRAG_PAYLOAD);
        }
        unsigned i = c->count;                                           /* the last fragment runs fastest */
        while (i > 0) {
            i--;
            if (i == c->fix) {
                if (i == 0) c->active = false;
                continue;
            }
            if (++c->idx[i] < c->n[i]) break;
            c->idx[i] = 0;
            if (i == 0) c->active = false;
        }
        if (use) {
            c->combos++;
            *pair = p;
            return true;
        }
    }
    return false;
}

void ctl_cand_bad_pair(ctl_cand_t *c, unsigned pair) { c->bad_pairs |= (uint16_t)(1u << pair); }
