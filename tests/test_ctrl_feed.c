/*
 * test_ctrl_feed.c - a feed in karidns-ctrl (src/ctrld/ctrl_feed.c): manifests and the changes between them, against a plain list of the zones.
 */
#include "../src/ctrld/ctrl_feed.h"
#include "ctl_test.h"

#define NAMES 3000
typedef struct { bool in; uint8_t state; uint32_t serial; uint64_t size; uint8_t id[KRM_ID_LEN]; } is_t;
typedef struct { is_t z[NAMES]; uint8_t id[KRM_ID_LEN]; } set_t;

/* zone i: 0 is the root, the others "\3n<i>\4test" */
static uint16_t name(unsigned i, uint8_t w[64]) {
    if (i == 0) return w[0] = 0, 1;
    const int l = snprintf((char *)w + 1, 60, "n%u", i);
    w[0] = (uint8_t)l;
    memcpy(w + 1 + l, "\4test", 6);
    return (uint16_t)(l + 7);
}
static unsigned number(const krm_entry_t *e) { return e->name_len == 1 ? 0 : (unsigned)atoi((const char *)e->name + 2); }

static ctrl_feed_t F;
static set_t now;

static void say(unsigned i, uint8_t state) {
    uint8_t w[64];
    is_t *const z = &now.z[i];
    memset(z, 0, sizeof(*z));
    z->in = state != FEED_GONE;
    z->state = state;
    if (state == KRM_PRESENT) {
        z->serial = (uint32_t)t_rand();
        z->size = t_rand() >> 20;
        t_fill(z->id, sizeof(z->id));
    }
    const uint16_t n = name(i, w);
    CHECK(feed_say(&F, w, n, state, z->serial, z->size, state == KRM_PRESENT ? z->id : NULL));
}

/* The set is whole, and the manifest is made to its end; the number of steps */
static unsigned make(bool other) {
    unsigned n = 0;
    bool changed = false;
    feed_whole(&F);
    while (F.making) {
        CHECK(!changed && feed_make(&F, &changed) == CTL_OK);
        n++;
    }
    CHECK(changed == other && F.have);
    memcpy(now.id, F.id, sizeof(now.id));
    return n;
}

/* what a peer reads out of the root and the buckets is the list */
static void same_as(const set_t *s) {
    static krm_root_t root;
    static bool seen[NAMES];
    const char *why;
    uint8_t id[KRM_ID_LEN];
    unsigned n = 0, all = 0;
    CHECK(krm_manifest_id(F.root, F.root_len, id) && memcmp(id, F.id, sizeof(id)) == 0 && krm_root_decode(&root, F.root, F.root_len, &why));
    memset(seen, 0, sizeof(seen));
    for (unsigned k = 0; k < KRM_BUCKETS; k++) {
        krm_bucket_t b;
        krm_entry_t e, f;
        if (!krm_root_has(&root, k)) continue;
        const feed_bucket_t *const p = feed_bucket(&F, root.id[k]);
        CHECK(p && krm_bucket_id(p->b, p->len, id) && memcmp(id, root.id[k], sizeof(id)) == 0 && krm_bucket_open(&b, k, p->b, p->len, &why));
        while (krm_bucket_next(&b, &e)) {
            const unsigned i = number(&e);
            const is_t *const z = &s->z[i];
            CHECK(i < NAMES && !seen[i] && z->in && z->state == e.state && z->serial == e.serial && z->size == e.size && memcmp(z->id, e.id, sizeof(z->id)) == 0);
            CHECK(feed_find(&F, e.name, e.name_len, &f) && f.serial == e.serial && f.name_len == e.name_len);
            seen[i] = true;
            n++;
        }
    }
    for (unsigned i = 0; i < NAMES; i++) all += s->z[i].in;
    CHECK(n == all);
}

/* a peer that has `old` asks for the changes, an answer of cap octets at a time; false: they are not known any more */
static bool follow(set_t *old, size_t cap) {
    static uint8_t out[70000];
    while (memcmp(old->id, F.id, sizeof(old->id)) != 0) {
        size_t n = 0;
        uint8_t to[KRM_ID_LEN];
        if (!feed_changes(&F, old->id, out, cap, &n, to)) return false;
        CHECK(n > 0 && n <= cap && memcmp(to, old->id, sizeof(to)) != 0);
        for (size_t at = 0, l; at < n; at += l) {
            krm_entry_t e;
            l = feed_change_get(out + at, n - at, &e);
            CHECK(l > 0);
            is_t *const z = &old->z[number(&e)];
            memset(z, 0, sizeof(*z));
            z->in = e.state != FEED_GONE;
            z->state = e.state;
            z->serial = e.serial;
            z->size = e.size;
            memcpy(z->id, e.id, sizeof(z->id));
        }
        memcpy(old->id, to, sizeof(to));
    }
    for (unsigned i = 0; i < NAMES; i++) CHECK(old->z[i].in == now.z[i].in && (!now.z[i].in || memcmp(&old->z[i].state, &now.z[i].state, sizeof(is_t) - offsetof(is_t, state)) == 0));
    return true;
}

static void sets(void) {
    static set_t was[8];
    uint8_t w[64];
    krm_entry_t e;
    size_t n = 1;
    uint8_t to[KRM_ID_LEN], out[2000];
    memset(&now, 0, sizeof(now));
    CHECK(feed_start(&F, "f") && !F.have);
    CHECK(!feed_find(&F, w, name(5, w), &e) && !feed_changes(&F, now.id, out, sizeof(out), &n, to));
    make(true);                                  /* a feed without a zone has a manifest too */
    same_as(&now);
    CHECK(make(false) == 1);                     /* nothing was said: the same one */
    for (unsigned i = 0; i < NAMES; i += 2) say(i, i % 14 == 0 ? KRM_UNAVAILABLE : KRM_PRESENT);
    CHECK(!feed_find(&F, w, name(4, w), &e));    /* what is not whole yet is not seen */
    CHECK(make(true) > 1);
    same_as(&now);
    CHECK(feed_find(&F, w, name(4, w), &e) && e.serial == now.z[4].serial && !feed_find(&F, w, name(5, w), &e));
    CHECK(feed_changes(&F, now.id, out, sizeof(out), &n, to) && n == 0 && memcmp(to, now.id, sizeof(to)) == 0);
    /* a zone said again as it was, and one that comes and goes between two manifests, are no change */
    const is_t *const z = &now.z[4];
    CHECK(feed_say(&F, w, name(4, w), KRM_PRESENT, z->serial, z->size, z->id));
    say(5, KRM_PRESENT);
    say(5, FEED_GONE);
    make(false);
    /* 40 steps; a peer that is up to 7 behind gets there, with long and with short answers */
    for (int step = 0; step < 40; step++) {
        was[step % 8] = now;
        for (int k = (int)(t_rand() % 100) + 1; k > 0; k--) say((unsigned)(t_rand() % NAMES), t_rand() % 4 == 0 ? FEED_GONE : t_rand() % 8 == 0 ? KRM_UNAVAILABLE : KRM_PRESENT);
        say(1, KRM_PRESENT);
        make(true);
        same_as(&now);
        static set_t c;
        c = step >= 7 ? was[(step + 1) % 8] : now;
        CHECK(follow(&c, step % 2 ? 65000 : 12000));
    }
    /* one step alone that is more than an answer holds, and one that is more than the log holds */
    was[0] = now;
    for (unsigned i = 1; i < NAMES; i++) say(i, KRM_PRESENT);
    make(true);
    was[1] = now;
        CHECK(!follow(&was[0], 65000));
    for (int k = 0; k < 2; k++) {
        for (unsigned i = 0; i < NAMES; i++) say(i, KRM_PRESENT);
        make(true);
    }
    CHECK(!follow(&was[1], 65000));
    /* everything goes */
    was[2] = now;
    for (unsigned i = 0; i < NAMES; i++) say(i, FEED_GONE);
    make(true);
    same_as(&now);
    CHECK(follow(&was[2], 65000));
    feed_free(&F);
    CHECK(!F.used);
}

static void change_octets(void) {
    uint8_t w[64], b[FEED_CHANGE_MAX];
    krm_entry_t e = { .name = w, .state = KRM_PRESENT, .serial = 7, .size = 1u << 20 }, g;
    e.name_len = name(12, w);
    t_fill(e.id, sizeof(e.id));
    for (uint8_t state = 0; state <= FEED_GONE; state++) {
        e.state = state;
        const size_t n = feed_change_put(b, &e);
        CHECK(n == e.name_len + 1u + (state == KRM_PRESENT ? 60 : 0) && feed_change_get(b, n, &g) == n && g.state == state && g.name_len == e.name_len);
        CHECK(state != KRM_PRESENT || (g.serial == 7 && g.size == 1u << 20 && memcmp(g.id, e.id, sizeof(g.id)) == 0));
        for (size_t k = 0; k < n; k++) {
            uint8_t *const p = malloc(k + 1);    /* (its end is seen by ASan) */
            memcpy(p, b, k);
            CHECK(feed_change_get(p, k, &g) == 0);
            free(p);
        }
    }
    b[e.name_len] = FEED_GONE + 1;
    CHECK(feed_change_get(b, sizeof(b), &g) == 0);
    b[0] = 64;
    CHECK(feed_change_get(b, sizeof(b), &g) == 0);
    memset(b, 1, sizeof(b));                     /* a name without an end */
    CHECK(feed_change_get(b, sizeof(b), &g) == 0);
}

static void peers(void) {
    static uint8_t b[CTL_KCR_MAX];
    char *const P[] = { (char *)(uintptr_t)"one", (char *)(uintptr_t)"two" };
    ctl_kcr_t f;
    CHECK(feed_start(&F, "f") && !feed_has_peer(&F, "one"));
    for (unsigned n = 2; n > 0; n--) {
        const size_t l = ctl_kcr_put_feed(b, 0, "f", P, n);
        CHECK(l && ctl_kcr_next(b, l, CTL_KCR_BACKEND, false, &f) == (int)l && feed_peers(&F, &f));
        CHECK(feed_has_peer(&F, "one") && feed_has_peer(&F, "two") == (n == 2) && !feed_has_peer(&F, "on") && !feed_has_peer(&F, ""));
    }
    feed_free(&F);
}

int main(void) {
    printf("test_ctrl_feed\n");
    RUN(change_octets);
    RUN(peers);
    RUN(sets);
    printf("test_ctrl_feed: all tests passed\n");
    return 0;
}
