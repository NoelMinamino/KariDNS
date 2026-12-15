#ifndef COLLIDING_NAMES_H
#define COLLIDING_NAMES_H

/* Names that share the 32-bit hash of the image (dns_name_hash_ci(), FNV-1a), for the tests of what such names cost (test_zone_image.c, test_axfr_ixfr_engine.c).
 * FNV-1a is a chain: M6_BLOCKS blocks one after the other, each with two 6-character texts that lead from one state to the same next state, give
 * 2^M6_BLOCKS names with one hash. */
enum { M6_BLOCKS = 15, M6_NAMES = 1 << M6_BLOCKS, M6_TRY = 1 << 18 };
typedef struct { uint32_t h, v; } m6_try_t;
static int m6_cmp(const void *a, const void *b) {
    const m6_try_t *x = a, *y = b;
    return x->h < y->h ? -1 : x->h > y->h;
}
static void m6_text(uint32_t v, char *o) {
    for (int i = 0; i < 6; i++) { o[i] = "abcdefghijklmnopqrstuvwxyz0123456789"[v % 36]; v /= 36; }
    o[6] = '\0';
}
static uint32_t m6_fnv(uint32_t h, const char *s) {
    for (; *s; s++) { h ^= (uint8_t)*s; h *= 16777619u; }
    return h;
}
static bool m6_blocks(char blk[M6_BLOCKS][2][8]) {
    m6_try_t *e = malloc(M6_TRY * sizeof(*e));
    if (!e) return false;
    uint32_t h = 2166136261u;
    bool ok = true;
    for (int b = 0; b < M6_BLOCKS && ok; b++) {
        uint32_t i = 1;
        for (uint32_t k = 0; k < M6_TRY; k++) {
            char t[8];
            e[k].v = (uint32_t)(((uint64_t)k * 2654435761u + (uint64_t)b) % 2176782336u);
            m6_text(e[k].v, t);
            e[k].h = m6_fnv(h, t);
        }
        qsort(e, M6_TRY, sizeof(*e), m6_cmp);
        while (i < M6_TRY && (e[i].h != e[i - 1].h || e[i].v == e[i - 1].v)) i++;
        ok = i < M6_TRY;
        if (!ok) break;
        m6_text(e[i - 1].v, blk[b][0]);
        m6_text(e[i].v, blk[b][1]);
        h = e[i].h;
        if (b == M6_BLOCKS / 2) h = m6_fnv(h, ".");
    }
    free(e);
    return ok;
}

/* name i (below M6_NAMES) of the family */
static void m6_name(char blk[M6_BLOCKS][2][8], int i, char *name, size_t cap) {
    size_t l = 0;
    for (int b = 0; b < M6_BLOCKS; b++) l += (size_t)snprintf(name + l, cap - l, "%s%s", blk[b][(i >> b) & 1], b == M6_BLOCKS / 2 ? "." : "");
}

#endif
