/* dnsswarm: the cache of a forwarder (dnsswarm_cache.h).  Entries are in a hash table and in a list from the most to the least recently used one; the arrays
 * grow as they fill, so that many small forwarders cost little. */
#include "dnsswarm_cache.h"
#include <stdlib.h>
#include <string.h>

#define NIL 0xFFFFFFFFu
#define NEG_TTL_MAX 10800u   /* RFC 2308 5: one to three hours is a sensible limit */

enum { E_DATA = 1, E_ALIAS, E_NXDOMAIN, E_NODATA };

typedef struct {
    uint8_t *name;               /* the name, then (E_ALIAS) the target */
    uint64_t expires;
    uint32_t hash, hnext, prev, next;
    uint16_t type;               /* 0 for E_ALIAS and E_NXDOMAIN: they hold for every type */
    uint8_t kind, nlen, tlen;
    bool dobit, open;            /* open: the server's answer ended at this alias (the target is another server's) */
} ent_t;

struct sw_cache {
    ent_t *e;
    uint32_t *bucket;
    uint32_t cap, max, used, nbucket, head, tail, freel;
};

sw_cache_t *sw_cache_new(unsigned max) {
    sw_cache_t *c = calloc(1, sizeof *c);
    if (!c) return NULL;
    c->max = max ? max : 1;
    c->head = c->tail = c->freel = NIL;
    return c;
}

void sw_cache_free(sw_cache_t *c) {
    if (!c) return;
    for (uint32_t i = c->head; i != NIL; i = c->e[i].next) free(c->e[i].name);
    free(c->e);
    free(c->bucket);
    free(c);
}

unsigned sw_cache_count(const sw_cache_t *c) { return c->used; }

static uint32_t key_hash(const uint8_t *name, size_t n, uint16_t type, bool dobit) {   /* FNV-1a; an alias and an NXDOMAIN share type 0 */
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) h = (h ^ name[i]) * 16777619u;
    h = (h ^ type) * 16777619u;
    return (h ^ (dobit ? 1u : 0u)) * 16777619u;
}

static void lru_out(sw_cache_t *c, uint32_t i) {
    ent_t *e = &c->e[i];
    if (e->prev != NIL) c->e[e->prev].next = e->next; else c->head = e->next;
    if (e->next != NIL) c->e[e->next].prev = e->prev; else c->tail = e->prev;
}

static void lru_front(sw_cache_t *c, uint32_t i) {
    ent_t *e = &c->e[i];
    e->prev = NIL;
    e->next = c->head;
    if (c->head != NIL) c->e[c->head].prev = i; else c->tail = i;
    c->head = i;
}

static void drop(sw_cache_t *c, uint32_t i) {
    ent_t *e = &c->e[i];
    uint32_t *p = &c->bucket[e->hash & (c->nbucket - 1)];
    while (*p != i) p = &c->e[*p].hnext;
    *p = e->hnext;
    lru_out(c, i);
    free(e->name);
    e->name = NULL;
    e->hnext = c->freel;
    c->freel = i;
    c->used--;
}

static bool grow(sw_cache_t *c) {   /* room for more entries, and as many buckets as entries (a power of two) */
    uint32_t cap = c->cap ? c->cap * 2 : 16;
    ent_t *e = realloc(c->e, cap * sizeof *e);
    if (!e) return false;
    c->e = e;
    uint32_t *b = malloc(cap * sizeof *b);
    if (!b) return false;
    memset(b, 0xFF, cap * sizeof *b);
    for (uint32_t i = c->head; i != NIL; i = e[i].next) { e[i].hnext = b[e[i].hash & (cap - 1)]; b[e[i].hash & (cap - 1)] = i; }
    free(c->bucket);
    c->bucket = b;
    c->nbucket = cap;
    for (uint32_t i = cap; i-- > c->cap; ) { e[i].name = NULL; e[i].hnext = c->freel; c->freel = i; }
    c->cap = cap;
    return true;
}

/* the entry of a key, still valid at now; an expired one is dropped.  NIL = none */
static uint32_t find(sw_cache_t *c, uint64_t now, const uint8_t *name, size_t n, uint16_t type, bool dobit) {
    if (!c->nbucket) return NIL;
    uint32_t h = key_hash(name, n, type, dobit);
    for (uint32_t i = c->bucket[h & (c->nbucket - 1)]; i != NIL; i = c->e[i].hnext) {
        const ent_t *e = &c->e[i];
        if (e->hash != h || e->nlen != n || e->type != type || e->dobit != dobit || memcmp(e->name, name, n)) continue;
        if (now >= e->expires) { drop(c, i); return NIL; }
        lru_out(c, i);
        lru_front(c, i);
        return i;
    }
    return NIL;
}

int sw_cache_get(sw_cache_t *c, uint64_t now, const uint8_t *name, size_t nlen, uint16_t qtype, bool dobit) {
    uint8_t cur[255];
    if (nlen > sizeof cur) return SW_MISS;
    sw_name_lower(cur, name, nlen);
    bool open = false;
    for (unsigned hop = 0; hop <= SW_MAXCHAIN; hop++) {
        uint32_t i = find(c, now, cur, nlen, qtype, dobit);
        if (i != NIL) return c->e[i].kind == E_DATA ? SW_HIT : SW_HIT_NODATA;
        i = find(c, now, cur, nlen, 0, dobit);
        if (i == NIL) return open ? SW_HIT : SW_MISS;   /* (an answer that ended at the alias is the whole answer of this server) */
        const ent_t *e = &c->e[i];
        if (e->kind == E_NXDOMAIN) return SW_HIT_NXDOMAIN;
        open = e->open;
        nlen = e->tlen;
        memcpy(cur, e->name + e->nlen, nlen);
    }
    return SW_MISS;
}

static void put(sw_cache_t *c, uint64_t now, int kind, const uint8_t *name, size_t n, uint16_t type, bool dobit, uint32_t ttl, const uint8_t *target, size_t tlen, bool open) {
    if (ttl == 0) return;   /* RFC 1035 3.2.1: for this transaction only */
    uint32_t i = find(c, now, name, n, type, dobit);
    if (i != NIL) drop(c, i);
    if (c->used >= c->max) drop(c, c->tail);
    if (c->freel == NIL && !grow(c)) return;
    uint8_t *m = malloc(n + tlen);
    if (!m) return;
    memcpy(m, name, n);
    if (tlen) memcpy(m + n, target, tlen);
    i = c->freel;
    ent_t *e = &c->e[i];
    c->freel = e->hnext;
    *e = (ent_t){ .name = m, .expires = now + (uint64_t)ttl * 1000000000ull, .hash = key_hash(name, n, type, dobit), .type = type, .kind = (uint8_t)kind,
                  .nlen = (uint8_t)n, .tlen = (uint8_t)tlen, .dobit = dobit, .open = open };
    uint32_t *b = &c->bucket[e->hash & (c->nbucket - 1)];
    e->hnext = *b;
    *b = i;
    lru_front(c, i);
    c->used++;
}

void sw_cache_put(sw_cache_t *c, uint64_t now, const sw_ans_t *a, uint16_t qtype, bool dobit) {
    if (a->kind == SW_ANS_NONE) return;
    for (unsigned i = 0; i < a->n; i++)
        put(c, now, E_ALIAS, a->name[i], a->nlen[i], 0, dobit, a->cttl[i], a->name[i + 1], a->nlen[i + 1], a->kind == SW_ANS_ALIAS && i + 1 == a->n);
    const uint8_t *end = a->name[a->n];
    size_t el = a->nlen[a->n];
    uint32_t neg = a->ttl > NEG_TTL_MAX ? NEG_TTL_MAX : a->ttl;
    if (a->kind == SW_ANS_DATA) put(c, now, E_DATA, end, el, qtype, dobit, a->ttl, NULL, 0, false);
    else if (a->kind == SW_ANS_NXDOMAIN) put(c, now, E_NXDOMAIN, end, el, 0, dobit, neg, NULL, 0, false);
    else if (a->kind == SW_ANS_NODATA) put(c, now, E_NODATA, end, el, qtype, dobit, neg, NULL, 0, false);
}
