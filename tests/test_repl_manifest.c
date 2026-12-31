/*
 * test_repl_manifest.c - what a server knows of a feed that it takes, and whether a zone may go (src/server/xfr/dns_repl_manifest.c): manifests that are whole or not there, and the table of
 * decisions, every case of it.
 */
#include <openssl/evp.h>
#include "ctl_test.h"
static size_t t_changed_max = 8u << 20;
#define REPL_CHANGED_MAX t_changed_max
#include "../src/server/xfr/dns_repl_manifest.c"

/* ---- manifests ---- */

#define NZ 5000
static uint8_t g_name[NZ][32];
static size_t g_len[NZ];
static int g_bucket[NZ];
typedef struct { uint8_t *b[KRM_BUCKETS]; size_t len[KRM_BUCKETS]; uint8_t id[KRM_BUCKETS][48]; uint8_t root[KRM_ROOT_MAX], rid[48]; size_t rlen; uint64_t n; } set_t;

static int by_name(const void *a, const void *b) {
    const krm_entry_t *const x = a, *const y = b;
    const int c = memcmp(x->name, y->name, x->name_len < y->name_len ? x->name_len : y->name_len);
    return c ? c : (int)x->name_len - (int)y->name_len;
}

/* the zones i with i % step != skip; each with the id g */
static void set_make(set_t *s, int n, int step, int skip, uint8_t g) {
    static krm_entry_t e[NZ];
    static uint8_t out[KRM_BUCKET_MAX];
    static krm_root_t r;
    const char *why = "";
    memset(s, 0, sizeof(*s));
    memset(&r, 0, sizeof(r));
    for (unsigned k = 0; k < KRM_BUCKETS; k++) {
        uint32_t m = 0;
        for (int i = 0; i < n; i++) {
            if (g_bucket[i] != (int)k || i % step == skip) continue;
            e[m] = (krm_entry_t){ .name = g_name[i], .name_len = (uint16_t)g_len[i], .state = i % 7 == 0 };
            if (e[m].state == 0) {
                e[m].serial = (uint32_t)i;
                e[m].size = (uint64_t)i * 1000;
                memset(e[m].id, g, 48);
            }
            m++;
        }
        if (!m) continue;
        qsort(e, m, sizeof(e[0]), by_name);
        CHECK(krm_bucket_encode(k, e, m, out, sizeof(out), &s->len[k], &why) && krm_bucket_id(out, s->len[k], s->id[k]));
        s->b[k] = malloc(s->len[k]);
        memcpy(s->b[k], out, s->len[k]);
        krm_root_set(&r, k, s->id[k]);
        s->n += m;
    }
    s->rlen = krm_root_encode(&r, s->root);
    CHECK(krm_manifest_id(s->root, s->rlen, s->rid));
}
static void set_free(set_t *s) { for (unsigned k = 0; k < KRM_BUCKETS; k++) free(s->b[k]); }

/* fetches what is missing; returns how many buckets that were */
static unsigned fetch(repl_pending_t *p, const set_t *s) {
    const uint8_t *id;
    const char *why = "";
    unsigned n = 0;
    for (int k = -1; (k = repl_pending_missing(p, (unsigned)(k + 1), &id)) >= 0; n++) {
        CHECK(memcmp(id, s->id[k], 48) == 0);
        uint8_t *const exact = malloc(s->len[k]);      /* (gone afterwards: the manifest has a copy) */
        memcpy(exact, s->b[k], s->len[k]);
        CHECK(repl_pending_bucket(p, (unsigned)k, exact, s->len[k], 1000000, 2000000, &why) == REPL_OK);
        free(exact);
    }
    return n;
}

static repl_manifest_t *take(const set_t *s, const repl_manifest_t *now, unsigned *fetched) {
    repl_pending_t *p;
    const char *why = "";
    CHECK(repl_pending_new(s->rid, s->root, s->rlen, now, NULL, &p, &why) == REPL_OK && memcmp(repl_pending_id(p), s->rid, 48) == 0);
    *fetched = fetch(p, s);
    repl_manifest_t *const m = repl_pending_done(p);
    CHECK(m && memcmp(repl_manifest_id(m), s->rid, 48) == 0 && repl_manifest_count(m) == s->n);
    return m;
}

static void manifests(void) {
    static set_t a, b, none;
    unsigned fa, fb;
    const uint8_t *id;
    const char *why = "";
    krm_entry_t e;
    set_make(&a, NZ, NZ + 1, -1, 1);
    set_make(&b, NZ, 1000, 17, 1);               /* five zones fewer */
    set_make(&none, 0, 2, -1, 1);
    repl_manifest_t *const ma = take(&a, NULL, &fa), *const mb = take(&b, ma, &fb);
    CHECK(fa > 900 && fb >= 1 && fb <= 5);       /* (only the buckets that differ) */
    for (int i = 0; i < NZ; i++) {
        CHECK(repl_manifest_find(ma, g_name[i], g_len[i], &e) == 1 && e.name_len == g_len[i] && memcmp(e.name, g_name[i], g_len[i]) == 0 && e.state == (i % 7 == 0) && (e.state || (e.serial == (uint32_t)i && e.id[47] == 1)));
        CHECK(repl_manifest_find(mb, g_name[i], g_len[i], NULL) == (i % 1000 != 17));
    }
    CHECK(repl_manifest_find(ma, (const uint8_t *)"\2zz", 4, NULL) == 0 && repl_manifest_find(ma, (const uint8_t *)"", 1, NULL) == 0);
    CHECK(repl_manifest_find(ma, (const uint8_t *)"\2ZZ", 4, NULL) == -1);      /* (no name that a manifest can have: nothing is said) */
    krm_test_fail_hash = true;
    CHECK(repl_manifest_find(ma, g_name[0], g_len[0], NULL) == -1);
    krm_test_fail_hash = false;
    repl_cursor_t c = { 0, 0 };
    uint64_t n = 0;
    while (repl_manifest_next(mb, &c, &e)) n += repl_manifest_find(ma, e.name, e.name_len, NULL) == 1;
    CHECK(n == b.n && !repl_manifest_next(mb, &c, &e));
    repl_manifest_free(ma);                      /* (the buckets of both stay with the other one) */
    CHECK(repl_manifest_find(mb, g_name[1], g_len[1], NULL) == 1);
    /* an empty one: whole at once */
    unsigned fn;
    repl_manifest_t *const mn = take(&none, mb, &fn);
    CHECK(fn == 0 && repl_manifest_count(mn) == 0 && repl_manifest_find(mn, g_name[1], g_len[1], NULL) == 0);
    c = (repl_cursor_t){ 0, 0 };
    CHECK(!repl_manifest_next(mn, &c, &e));
    repl_manifest_free(mn);

    /* never whole before the last bucket is there, whichever is missing; a newer root takes over what has come */
    repl_pending_t *p, *q;
    CHECK(repl_pending_new(a.rid, a.root, a.rlen, NULL, NULL, &p, &why) == REPL_OK);
    unsigned put = 0;
    for (int k = -1; (k = repl_pending_missing(p, (unsigned)(k + 1), &id)) >= 0;) {
        CHECK(!repl_pending_done(p));
        if (put++ == 600) break;
        CHECK(repl_pending_bucket(p, (unsigned)k, a.b[k], a.len[k], 1000000, 2000000, &why) == REPL_OK);
        CHECK(repl_pending_bucket(p, (unsigned)k, a.b[k], a.len[k], 1000000, 2000000, &why) == REPL_WRONG);      /* (twice) */
    }
    CHECK(repl_pending_new(b.rid, b.root, b.rlen, NULL, p, &q, &why) == REPL_OK);
    repl_pending_free(p);
    const unsigned rest = fetch(q, &b);
    CHECK(rest >= fa - 600 && rest <= fa - 600 + 5);
    repl_manifest_t *const mq = repl_pending_done(q);
    CHECK(mq && repl_manifest_count(mq) == b.n);
    repl_manifest_free(mq);

    /* what is not right: another id, a root and a bucket with a changed octet, the bucket of another number, one that nobody asked for */
    CHECK(repl_pending_new(b.rid, a.root, a.rlen, NULL, NULL, &p, &why) == REPL_WRONG && !p && strstr(why, "another id"));
    CHECK(repl_pending_new(a.rid, a.root, a.rlen - 48, NULL, NULL, &p, &why) == REPL_WRONG && !p);
    uint8_t x[48];
    CHECK(krm_manifest_id(a.root, a.rlen - 48, x) && repl_pending_new(x, a.root, a.rlen - 48, NULL, NULL, &p, &why) == REPL_WRONG && !p);      /* the id is right, the root is not */
    CHECK(repl_pending_new(a.rid, a.root, a.rlen, NULL, NULL, &p, &why) == REPL_OK);
    const int k0 = repl_pending_missing(p, 0, &id), k1 = repl_pending_missing(p, (unsigned)k0 + 1, &id);
    a.b[k0][a.len[k0] - 1] ^= 1;
    CHECK(repl_pending_bucket(p, (unsigned)k0, a.b[k0], a.len[k0], 1000000, 2000000, &why) == REPL_WRONG);
    a.b[k0][a.len[k0] - 1] ^= 1;
    CHECK(repl_pending_bucket(p, (unsigned)k0, a.b[k1], a.len[k1], 1000000, 2000000, &why) == REPL_WRONG && repl_pending_bucket(p, KRM_BUCKETS, a.b[k1], a.len[k1], 1000000, 2000000, &why) == REPL_WRONG);
    CHECK(repl_pending_missing(p, 0, &id) == k0 && repl_pending_bucket(p, (unsigned)k0, a.b[k0], a.len[k0], 1000000, 2000000, &why) == REPL_OK);
    repl_pending_free(p);
    /* a root that names the bucket of another number under this one: its hash is right, and it is refused all the same */
    static krm_root_t r;
    memset(&r, 0, sizeof(r));
    krm_root_set(&r, (unsigned)k0, a.id[k1]);
    uint8_t rb[KRM_ROOT_MAX];
    const size_t rl = krm_root_encode(&r, rb);
    CHECK(krm_manifest_id(rb, rl, x) && repl_pending_new(x, rb, rl, mb, NULL, &p, &why) == REPL_OK);
    CHECK(repl_pending_bucket(p, (unsigned)k0, a.b[k1], a.len[k1], 1000000, 2000000, &why) == REPL_WRONG && !repl_pending_done(p));
    repl_pending_free(p);

    /* no memory, at every allocation, and a hash function that fails: nothing is lost */
    for (int f = 1; f <= 2; f++) {
        repl_test_fail_alloc = f;
        const repl_rc_t rc = repl_pending_new(b.rid, b.root, b.rlen, mb, NULL, &p, &why);
        CHECK((rc == REPL_NO_MEMORY) == (f == 1) && (rc == REPL_OK) == (p != NULL));
        if (!p) continue;
        CHECK(!repl_pending_done(p));            /* the second one */
        repl_manifest_t *const again = repl_pending_done(p);
        CHECK(again && repl_manifest_count(again) == b.n);
        repl_manifest_free(again);
    }
    CHECK(repl_pending_new(a.rid, a.root, a.rlen, NULL, NULL, &p, &why) == REPL_OK);
    repl_test_fail_alloc = 1;
    CHECK(repl_pending_bucket(p, (unsigned)k0, a.b[k0], a.len[k0], 1000000, 2000000, &why) == REPL_NO_MEMORY && repl_test_fail_alloc == 0 && repl_pending_missing(p, 0, &id) == k0);
    krm_test_fail_hash = true;
    CHECK(repl_pending_bucket(p, (unsigned)k0, a.b[k0], a.len[k0], 1000000, 2000000, &why) == REPL_NO_MEMORY && repl_pending_new(a.rid, a.root, a.rlen, NULL, NULL, &q, &why) == REPL_NO_MEMORY && !q);
    krm_test_fail_hash = false;
    CHECK(repl_pending_bucket(p, (unsigned)k0, a.b[k0], a.len[k0], 1000000, 2000000, &why) == REPL_OK);
    repl_pending_free(p);
    repl_pending_free(NULL);
    /* too many zones, by this manifest or by all together: no memory is taken for the bucket that goes over it, and everything that goes gives its room back */
    for (int round = 0; round < 3; round++) {
        const uint64_t most = round == 0 ? a.n - 1 : a.n, all = 2 * a.n;
        const repl_rc_t full = round == 2 ? REPL_NO_ROOM : REPL_MANY;
        repl_manifest_t *const mc = round == 2 ? take(&a, NULL, &fa) : NULL;      /* (mb is there too: with these two there is room for less than a third one) */
        CHECK(repl_pending_new(a.rid, a.root, a.rlen, NULL, NULL, &p, &why) == REPL_OK);
        int k = -1;
        repl_rc_t rc = REPL_OK;
        for (uint64_t had = 0; rc == REPL_OK && (k = repl_pending_missing(p, (unsigned)(k + 1), &id)) >= 0;) {
            krm_bucket_t open;
            CHECK(krm_bucket_open(&open, (unsigned)k, a.b[k], a.len[k], &why));
            repl_test_fail_alloc = 1;
            rc = repl_pending_bucket(p, (unsigned)k, a.b[k], a.len[k], most, all, &why);
            CHECK((rc == full) == (repl_test_fail_alloc == 1) && (rc == full) == (had + open.left > (round == 2 ? a.n - b.n : most)));
            repl_test_fail_alloc = 0;
            if (rc == REPL_NO_MEMORY) rc = repl_pending_bucket(p, (unsigned)k, a.b[k], a.len[k], most, all, &why);
            had += open.left;
        }
        CHECK((rc == full) == (round != 1));
        repl_pending_free(p);
        repl_manifest_free(mc);
    }
    repl_manifest_free(mb);
    repl_manifest_free(NULL);
    set_free(&a);
    set_free(&b);
    set_free(&none);
}

/* ---- changes ---- */

/* What a feed has of the first names, and its manifest from whole buckets */
#define NM 200
static struct { bool in; uint8_t state, g; uint32_t serial; } M[NM];
static int g_nm, g_mz[NM];                       /* the zones of the first buckets, so that buckets become empty and new all the time */
static krm_entry_t m_entry(int i) {
    krm_entry_t e = { .name = g_name[g_mz[i]], .name_len = (uint16_t)g_len[g_mz[i]], .state = M[i].state };
    if (M[i].state == KRM_PRESENT) {
        e.serial = M[i].serial;
        e.size = M[i].serial * 100ull;
        memset(e.id, M[i].g, 48);
    }
    return e;
}
static void m_set(set_t *s) {
    static uint8_t out[KRM_BUCKET_MAX];
    static krm_root_t r;
    const char *why = "";
    set_free(s);
    memset(s, 0, sizeof(*s));
    memset(&r, 0, sizeof(r));
    for (unsigned k = 0; k < 40; k++) {
        krm_entry_t e[NM];
        uint32_t n = 0;
        for (int i = 0; i < g_nm; i++) if (M[i].in && g_bucket[g_mz[i]] == (int)k) e[n++] = m_entry(i);
        if (!n) continue;
        qsort(e, n, sizeof(e[0]), by_name);
        CHECK(krm_bucket_encode(k, e, n, out, sizeof(out), &s->len[k], &why) && krm_bucket_id(out, s->len[k], s->id[k]));
        s->b[k] = malloc(s->len[k]);
        memcpy(s->b[k], out, s->len[k]);
        krm_root_set(&r, k, s->id[k]);
        s->n += n;
    }
    s->rlen = krm_root_encode(&r, s->root);
    CHECK(krm_manifest_id(s->root, s->rlen, s->rid));
}
static size_t put_change(uint8_t *p, const krm_entry_t *e, uint8_t state) {
    size_t n = e->name_len;
    memcpy(p, e->name, n);
    p[n++] = state;
    if (state != KRM_PRESENT) return n;
    for (int i = 3; i >= 0; i--) p[n++] = (uint8_t)(e->serial >> (8 * i));
    for (int i = 7; i >= 0; i--) p[n++] = (uint8_t)(e->size >> (8 * i));
    memcpy(p + n, e->id, 48);
    return n + 48;
}
/* some changes of the feed, in their order */
static size_t m_change(uint8_t *z) {
    size_t len = 0;
    const bool all = t_rand() % 40 == 0;         /* everything goes, or everything is there */
    const uint8_t what = (uint8_t)(t_rand() % 2 ? GONE : KRM_PRESENT);
    const int n = all ? g_nm : 1 + (int)(t_rand() % (t_rand() % 4 ? 5 : 60));
    for (int q = 0; q < n; q++) {
        const int i = all ? q : (int)(t_rand() % (unsigned)g_nm);
        const uint8_t to = all ? what : (uint8_t)(t_rand() % 3);
        M[i].in = to != GONE;
        M[i].state = to == GONE ? 0 : to;
        M[i].serial++;
        M[i].g = (uint8_t)t_rand();
        const krm_entry_t e = m_entry(i);
        len += put_change(z + len, &e, to);
    }
    return len;
}
static void same_as(const repl_manifest_t *m, const set_t *s) {
    krm_entry_t e;
    CHECK(memcmp(repl_manifest_id(m), s->rid, 48) == 0 && repl_manifest_count(m) == s->n);
    for (unsigned k = 0; k < KRM_BUCKETS; k++) CHECK((m->b[k] != NULL) == (s->b[k] != NULL) && (!m->b[k] || (m->b[k]->len == s->len[k] && memcmp(m->b[k]->buf, s->b[k], s->len[k]) == 0 && memcmp(m->b[k]->id, s->id[k], 48) == 0)));
    for (int i = 0; i < g_nm; i++) {
        const krm_entry_t is = m_entry(i);
        CHECK(repl_manifest_find(m, is.name, is.name_len, &e) == M[i].in && (!M[i].in || (e.state == is.state && e.serial == is.serial && memcmp(e.id, is.id, 48) == 0)));
    }
}
static void changes(void) {
    static uint8_t z[NM * 100];
    static set_t s;
    const char *why = "";
    unsigned got, empty = 0, bad = 0;
    for (int i = 0; i < NZ && g_nm < NM; i++) if (g_bucket[i] < 40) g_mz[g_nm++] = i;
    CHECK(g_nm > 100);
    m_set(&s);
    repl_manifest_t *now = take(&s, NULL, &got), *m;
    for (int round = 0; round < 10000; round++) {
        const size_t len = m_change(z);
        m_set(&s);
        empty += s.n == 0;
        const uint64_t named = g_named;
        if (round % 50 == 0) {                   /* no memory, at each allocation, and a hash function that fails: nothing is there, and nothing is kept */
            repl_rc_t rc = REPL_NO_MEMORY;
            int f = 1;
            for (; rc == REPL_NO_MEMORY; f++) {
                repl_test_fail_alloc = f;
                rc = repl_manifest_changed(now, s.rid, z, len, 1000000, 2000000, &m, &why);
                CHECK(rc == REPL_OK || (rc == REPL_NO_MEMORY && !m && g_named == named && repl_test_fail_alloc == 0));
            }
            repl_test_fail_alloc = 0;
            CHECK(rc == REPL_OK && f > 4);
            repl_manifest_free(m);
            krm_test_fail_hash = true;
            CHECK(repl_manifest_changed(now, s.rid, z, len, 1000000, 2000000, &m, &why) == REPL_NO_MEMORY && !m);
            krm_test_fail_hash = false;
        }
        if (round % 5 == 0) {                    /* an octet is another one, or the last ones are missing: refused, unless it stands in a change that a later one takes back */
            const size_t at = t_rand() % len, cut = t_rand() % 2 ? 1 + t_rand() % (len < 70 ? len : 70) : 0;
            const uint8_t was = z[at];
            if (!cut) z[at] ^= (uint8_t)(1u << (t_rand() % 8));
            const repl_rc_t rc = repl_manifest_changed(now, s.rid, z, len - cut, 1000000, 2000000, &m, &why);
            CHECK(rc == REPL_WRONG || rc == REPL_OK);
            bad += rc == REPL_WRONG;
            CHECK((rc == REPL_OK) == (m != NULL) && (rc == REPL_OK || g_named == named));
            if (m) same_as(m, &s);
            repl_manifest_free(m);
            z[at] = was;
        }
        CHECK(repl_manifest_changed(now, s.rid, z, len, s.n, named + s.n, &m, &why) == REPL_OK);
        same_as(m, &s);
        if (s.n > 0) {
            repl_manifest_t *x;
            CHECK(repl_manifest_changed(now, s.rid, z, len, s.n - 1, 2000000, &x, &why) == REPL_MANY && !x);
            CHECK(repl_manifest_changed(now, s.rid, z, len, s.n, g_named, &x, &why) == (g_named > named ? REPL_NO_ROOM : REPL_OK));
            repl_manifest_free(x);
            t_changed_max = 10;
            CHECK(repl_manifest_changed(now, s.rid, z, len, 1000000, 2000000, &x, &why) == (g_named > named ? REPL_NO_ROOM : REPL_OK));
            repl_manifest_free(x);
            t_changed_max = 8u << 20;
        }
        repl_manifest_free(now);                 /* (what they share stays) */
        now = m;
        same_as(now, &s);
    }
    CHECK(empty > 20 && bad > 1000);
    /* another manifest than the one that they begin at, and a name with capital letters */
    const size_t len = m_change(z);
    M[0].serial++, M[0].in = true, M[0].state = KRM_PRESENT;
    m_set(&s);
    CHECK(repl_manifest_changed(now, s.rid, z, len, 1000000, 2000000, &m, &why) == REPL_WRONG && !m && strstr(why, "lead to another one"));
    z[1] = 'Z';
    CHECK(repl_manifest_changed(now, s.rid, z, len, 1000000, 2000000, &m, &why) == REPL_WRONG && !m && strstr(why, "capital"));
    repl_manifest_free(now);
    set_free(&s);
    CHECK(g_named == 0);
}

/* ---- the decision ---- */

#define K 1u       /* known */
#define L 2u       /* lists */
#define S 4u       /* spoke */
static repl_case_t one(bool frozen, bool local, bool data, bool young, uint32_t owner, unsigned n, unsigned a, unsigned b) {
    repl_case_t c = { .frozen = frozen, .local = local, .data = data, .young = young, .owner = owner, .n = n };
    c.v[0] = (repl_voice_t){ 11, a & K, a & L, a & S };
    c.v[1] = (repl_voice_t){ 22, b & K, b & L, b & S };
    return c;
}

/* The table of the plan, 4.1, written down once more by hand */
static void table(void) {
    enum { KEEP = REPL_KEEP, OVER = REPL_HAND_OVER, GO = REPL_GO };
    static const struct { bool frozen, local, data, young; uint32_t owner; unsigned n, a, b; int fate; uint32_t to; int why; } T[] = {
        { 1, 1, 0, 0, 11, 0, 0, 0, KEEP, 0, 0 }, { 1, 0, 1, 0, 11, 1, K, 0, KEEP, 0, 0 },                                        /* 1 */
        { 0, 1, 1, 1, 11, 1, K | L, 0, GO, 0, REPL_GO_LOCAL }, { 0, 1, 1, 0, 0, 0, 0, 0, GO, 0, REPL_GO_LOCAL },                /* 2 */
        { 0, 0, 1, 1, 11, 0, 0, 0, GO, 0, REPL_GO_NO_FEED }, { 0, 0, 1, 0, 0, 0, 0, 0, GO, 0, REPL_GO_NO_FEED },                /* 3 */
        { 0, 0, 1, 0, 11, 1, K | L, 0, KEEP, 0, 0 }, { 0, 0, 0, 0, 22, 2, K | L, K | L, KEEP, 0, 0 },                           /* 4: the one that has it, although the other one is in front */
        { 0, 0, 1, 0, 11, 2, 0, K | L, KEEP, 0, 0 },                                                                            /* 5: silent since the start, and it answers */
        { 0, 0, 0, 0, 11, 2, 0, K | L, OVER, 22, 0 },                                                                           /* 6: ... it does not answer */
        { 0, 0, 1, 0, 11, 2, K, K | L, OVER, 22, 0 }, { 0, 0, 1, 0, 0, 2, K | L, K | L, OVER, 11, 0 }, { 0, 0, 1, 0, 99, 1, K | L, 0, OVER, 11, 0 },
        { 0, 0, 0, 0, 11, 1, 0, 0, KEEP, 0, 0 }, { 0, 0, 0, 0, 11, 2, 0, K, KEEP, 0, 0 },                                       /* 7 */
        { 0, 0, 1, 1, 11, 2, K, 0, KEEP, 0, 0 }, { 0, 0, 1, 0, 11, 2, K, 0, GO, 0, REPL_GO_NOT_LISTED },                        /* 8, and after a minute */
        { 0, 0, 1, 1, 11, 2, K, K, GO, 0, REPL_GO_NOT_LISTED }, { 0, 0, 1, 1, 11, 1, K, 0, GO, 0, REPL_GO_NOT_LISTED },         /* 9 */
        { 0, 0, 1, 0, 0, 2, K | S, K | S, GO, 0, REPL_GO_NOBODY },                                                              /* 10 */
        { 0, 0, 1, 0, 0, 2, K | S, K, KEEP, 0, 0 }, { 0, 0, 1, 0, 0, 2, K | S, 0, KEEP, 0, 0 }, { 0, 0, 0, 0, 0, 1, 0, 0, KEEP, 0, 0 },      /* 11 */
    };
    for (size_t i = 0; i < sizeof(T) / sizeof(T[0]); i++) {
        const repl_case_t c = one(T[i].frozen, T[i].local, T[i].data, T[i].young, T[i].owner, T[i].n, T[i].a, T[i].b);
        uint32_t to = 77;
        repl_reason_t why = 0;
        const int f = repl_fate(&c, &to, &why);
        if (f != T[i].fate || to != T[i].to || (int)why != T[i].why) {
            printf("FAIL line %zu of the table: %d %u %d\n", i, f, to, (int)why);
            exit(1);
        }
    }
}

/* Every case with up to two feeds: what has to be true of a zone that goes, and of one that changes its owner, whatever the rows say */
static void every_case(void) {
    static const uint32_t OWNER[] = { 0, 11, 22, 99 };
    unsigned seen[3] = { 0 };
    for (unsigned bits = 0; bits < 16; bits++) for (unsigned o = 0; o < 4; o++) for (unsigned n = 0; n <= 2; n++) for (unsigned a = 0; a < 8; a++) for (unsigned b = 0; b < 8; b++) {
        if (((a & (L | S)) && !(a & K)) || ((b & (L | S)) && !(b & K))) continue;      /* (a feed without a manifest says nothing) */
        const repl_case_t c = one(bits & 1, bits & 2, bits & 4, bits & 8, OWNER[o], n, a, b);
        uint32_t to = 77;
        repl_reason_t why = 0;
        const repl_fate_t f = repl_fate(&c, &to, &why);
        const bool la = n > 0 && (a & L), lb = n > 1 && (b & L);
        const bool owned = (c.owner == 11 && n > 0) || (c.owner == 22 && n > 1);
        const unsigned own = c.owner == 11 ? a : b, rest = c.owner == 11 ? (n > 1 ? b : K) : a;
        seen[f]++;
        CHECK((f == REPL_HAND_OVER) == (to != 0) && (f == REPL_GO) == (why != 0));
        if (c.frozen) CHECK(f == REPL_KEEP);
        if (f == REPL_GO && !c.local && n > 0) {
            CHECK(!la && !lb);                                      /* no feed lists it */
            CHECK(!owned || (own & K));                             /* its owner has said so itself */
            CHECK(!owned || !c.young || (rest & K));                /* ... and after a start the others were heard */
            CHECK(owned || ((a & S) && (n < 2 || (b & S))));        /* no owner: all of them have spoken */
        }
        if (f == REPL_HAND_OVER) CHECK(!c.local && to != c.owner && (to == 11 ? la : to == 22 && lb) && !(owned && (own & L)) && (to == 11 || !la || c.owner == 11));
        /* and nothing stays without a reason */
        if (f == REPL_KEEP && !c.frozen) CHECK(!c.local && n > 0 && (owned ? (own & L) || !(own & K) || (c.young && !(rest & K)) : !la && !lb));
        if (f == REPL_KEEP && !c.frozen && owned && (own & K) && !(own & L)) CHECK(!la && !lb);
    }
    CHECK(seen[0] > 100 && seen[1] > 100 && seen[2] > 100);
    printf("    %u stay, %u change their owner, %u go\n", seen[0], seen[1], seen[2]);
    /* sixteen of them: the first one that lists it */
    repl_case_t c = { .data = true, .n = REPL_SUBS_MAX };
    uint32_t to;
    repl_reason_t why;
    for (unsigned i = 0; i < REPL_SUBS_MAX; i++) c.v[i] = (repl_voice_t){ i + 1, true, i >= 9, true };
    CHECK(repl_fate(&c, &to, &why) == REPL_HAND_OVER && to == 10);
    for (unsigned i = 0; i < REPL_SUBS_MAX; i++) c.v[i].lists = false;
    CHECK(repl_fate(&c, &to, &why) == REPL_GO && why == REPL_GO_NOBODY);
    c.v[15].spoke = false;
    CHECK(repl_fate(&c, &to, &why) == REPL_KEEP);
}

int main(void) {
    printf("test_repl_manifest\n");
    for (int i = 0; i < NZ; i++) {
        const int l = snprintf((char *)g_name[i] + 1, 20, "z%d", i * 7919 % 100003);
        g_name[i][0] = (uint8_t)l;
        memcpy(g_name[i] + 1 + l, "\4test", 6);
        g_len[i] = (size_t)l + 7;
        CHECK((g_bucket[i] = krm_bucket_of(g_name[i], g_len[i])) >= 0);
    }
    RUN(manifests);
    RUN(changes);
    RUN(table);
    RUN(every_case);
    printf("PASS: test_repl_manifest\n");
    return 0;
}
