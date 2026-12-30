/*
 * test_ctrl_feed.c - a feed in karidns-ctrl (src/ctrld/ctrl_feed.c): manifests and the changes between them, against a plain list of the zones.
 */
#include <dirent.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>

#include "../src/ctrld/ctrl_feed.h"
#include "ctl_test.h"

#define NAMES 6000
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
static bool with_peers(unsigned n) {             /* the first n of these */
    static uint8_t b[CTL_KCR_MAX];
    char *const P[] = { (char *)(uintptr_t)"one", (char *)(uintptr_t)"two" };
    ctl_kcr_t f;
    const size_t l = ctl_kcr_put_feed(b, 0, 1, "f", P, n);
    return l && ctl_kcr_next(b, l, CTL_KCR_BACKEND, false, &f) == (int)l && feed_peers(&F, &f);
}

/* the directory of the files, and how much room it has: 0 none, 1 always, 2 now and then */
static char g_dir[] = "/tmp/test_ctrl_feed.XXXXXX";
static int g_room;
static bool room(void *arg, size_t n) {
    CHECK(arg == &g_room && n > 0);
    return g_room == 1 || (g_room == 2 && t_rand() % 2);
}
static feed_files_t G = { .dir = -1, .room = room, .arg = &g_room };
static unsigned files(void) {
    unsigned n = 0;
    DIR *const d = opendir(g_dir);
    CHECK(d);
    for (const struct dirent *e; (e = readdir(d)) != NULL;) n += e->d_name[0] != '.';
    closedir(d);
    return n;
}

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
        uint32_t len = 0;
        int rc = -1;
        const uint8_t *const p = feed_bucket(&F, "one", root.id[k], &len, &rc);
        CHECK(rc == 0);
        CHECK(p && krm_bucket_id(p, len, id) && memcmp(id, root.id[k], sizeof(id)) == 0 && krm_bucket_open(&b, k, p, len, &why));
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

/* Can this peer still fetch the whole of this manifest, which may be one of before?  What it gets is right */
static bool whole(const set_t *s, const char *peer) {
    static krm_root_t root;
    const char *why;
    uint8_t id[KRM_ID_LEN];
    uint32_t len = 0;
    unsigned n = 0, all = 0, no = 0;
    int rc;
    const uint8_t *const p = feed_root(&F, peer, s->id, &len);
    if (!p) return false;
    CHECK(krm_manifest_id(p, len, id) && memcmp(id, s->id, sizeof(id)) == 0 && krm_root_decode(&root, p, len, &why));
    for (unsigned k = 0; k < KRM_BUCKETS; k++) {
        krm_bucket_t b;
        krm_entry_t e;
        if (!krm_root_has(&root, k)) continue;
        const uint32_t l = feed_bucket_len(&F, peer, root.id[k]);
        const uint8_t *const o = feed_bucket(&F, peer, root.id[k], &len, &rc);
        CHECK(rc == 0 && (o ? l == len : l == 0));
        no += !o;
        if (!o) continue;
        CHECK(krm_bucket_id(o, len, id) && memcmp(id, root.id[k], sizeof(id)) == 0 && krm_bucket_open(&b, k, o, len, &why));
        while (krm_bucket_next(&b, &e)) {
            const is_t *const z = &s->z[number(&e)];
            CHECK(z->in && z->state == e.state && z->serial == e.serial && memcmp(z->id, e.id, sizeof(z->id)) == 0);
            n++;
        }
    }
    for (unsigned i = 0; i < NAMES; i++) all += s->z[i].in;
    CHECK(no || n == all);
    return no == 0;
}

/* a peer that has `old` asks for the changes, an answer of cap octets at a time; false: they are not known any more */
static bool follow(set_t *old, size_t cap) {
    static uint8_t out[70000];
    uint32_t left, before = 0;
    ctl_when_t until;
    while (memcmp(old->id, F.id, sizeof(old->id)) != 0) {
        size_t n = 0;
        uint32_t c = 0;
        uint8_t to[KRM_ID_LEN];
        if (!feed_changes(&F, "one", old->id, out, cap, &n, to, &left, &until)) return false;
        CHECK(n > 0 && n <= cap && memcmp(to, old->id, sizeof(to)) != 0 && (left == 0) == (memcmp(to, F.id, sizeof(to)) == 0));
        for (size_t at = 0, l; at < n; at += l, c++) {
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
        CHECK(!before || before == c + left);
        before = left;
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
    uint32_t left;
    ctl_when_t until;
    memset(&now, 0, sizeof(now));
    CHECK(feed_start(&F, "f", 1, &G) && !F.have && with_peers(1));
    CHECK(!feed_find(&F, w, name(5, w), &e) && !feed_changes(&F, "one", now.id, out, sizeof(out), &n, to, &left, &until));
    make(true);                                  /* a feed without a zone has a manifest too */
    same_as(&now);
    CHECK(make(false) == 1);                     /* nothing was said: the same one */
    for (unsigned i = 0; i < NAMES; i += 2) say(i, i % 14 == 0 ? KRM_UNAVAILABLE : KRM_PRESENT);
    CHECK(!feed_find(&F, w, name(4, w), &e));    /* what is not whole yet is not seen */
    CHECK(make(true) > 1);
    same_as(&now);
    CHECK(feed_find(&F, w, name(4, w), &e) && e.serial == now.z[4].serial && !feed_find(&F, w, name(5, w), &e));
    CHECK(feed_changes(&F, "one", now.id, out, sizeof(out), &n, to, &left, &until) && n == 0 && memcmp(to, now.id, sizeof(to)) == 0);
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
        CHECK(G.dir < 0 || g_room != 1 || F.held < FEED_MEM + KRM_BUCKETS * (FEED_PIECE + FEED_CHANGE_MAX));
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
        CHECK((G.dir >= 0 && g_room > 0) == (files() > 0) && (files() > 0) == (G.octets > 0));
    }
    CHECK(!follow(&was[1], 65000));
    /* everything goes */
    for (unsigned i = 3000; i < NAMES; i++) say(i, FEED_GONE);
    make(true);
    was[2] = now;
    for (unsigned i = 0; i < 3000; i++) say(i, FEED_GONE);
    make(true);
    same_as(&now);
    CHECK(follow(&was[2], 65000));
    CHECK(F.held == 0);
    say(3, KRM_PRESENT);
    for (unsigned i = 0; i < NAMES; i++) say(i, KRM_PRESENT);
    make(true);
    for (unsigned i = 0; i < 2 * NAMES; i++) say(i % NAMES, KRM_PRESENT);
    feed_free(&F);                               /* with what was said and is in no manifest yet */
    CHECK(!F.used && G.octets == 0 && files() == 0);
}

/* the same with files, and with a disk that is full, always or now and then */
static void in_files(void) {
    CHECK((G.dir = open(g_dir, O_RDONLY | O_DIRECTORY)) >= 0);
    for (g_room = 0; g_room < 3; g_room++) sets();
    g_room = 1;
    /* a file cannot be made: it stays in memory */
    const int dir = G.dir;
    CHECK((G.dir = open("/dev/null", O_RDONLY)) >= 0);
    CHECK(feed_start(&F, "f", 1, &G));
    for (unsigned i = 0; i < NAMES; i++) say(i, KRM_PRESENT);
    make(true);
    same_as(&now);
    CHECK(G.octets == 0 && F.held > FEED_MEM);
    feed_free(&F);
    close(G.dir);
    G.dir = dir;
}

/* the disk gives back something else, or nothing: there is no new manifest */
static void bad_disk(void) {
    for (int kind = 0; kind < 4; kind++) {
        unsigned k = 0;
        char path[100];
        bool changed;
        krm_entry_t e;
        uint8_t w[64];
        memset(&now, 0, sizeof(now));
        CHECK(feed_start(&F, "f", 1, &G));
        for (unsigned i = 0; i < NAMES; i++) say(i, KRM_PRESENT);
        make(true);
        for (int n = 0; n < 6; n++) for (unsigned i = 0; i < NAMES; i++) say(i, KRM_PRESENT);
        while (k < KRM_BUCKETS && (F.bucket[k].b || F.bucket[k].nfile == 0)) k++;
        CHECK(k < KRM_BUCKETS);
        snprintf(path, sizeof(path), "%s/%c%u.%u", g_dir, kind < 2 ? 't' : 'n', F.number, k);
        if (kind % 2) {
            CHECK(unlink(path) == 0);
        } else {
            const int fd = open(path, O_WRONLY);
            CHECK(fd >= 0 && pwrite(fd, "\377\377\377\377", 4, kind ? 0 : 60) == 4);
            close(fd);
        }
        unsigned i = 0;
        while (krm_bucket_of(w, name(i, w)) != (int)k) i++;
        int got = 0;
        if (kind == 1) CHECK(feed_find(&F, w, name(i, w), &e) == CTL_ERR && !feed_bucket(&F, "one", F.work->id[k], &(uint32_t){ 0 }, &got) && got == CTL_ERR);
        feed_whole(&F);
        int rc = CTL_OK;
        while (F.making && (rc = feed_make(&F, &changed)) == CTL_OK) { }
        CHECK(rc == CTL_ERR && F.making && memcmp(F.id, now.id, sizeof(now.id)) == 0);
        feed_free(&F);
        CHECK(G.octets == 0 && files() == 0);
    }
}

static void redo(void) {
    CHECK(!F.making);
    feed_redo(&F);
    CHECK(F.making);
    make(true);
}

/* a version of a zone that no batch can hold */
static void large(void) {
    uint8_t w[64], other[KRM_ID_LEN];
    krm_entry_t e;
    memset(&now, 0, sizeof(now));
    CHECK(feed_start(&F, "f", 1, &G));
    for (unsigned i = 0; i < 100; i++) say(i, KRM_PRESENT);
    make(true);
    const uint16_t n = name(7, w);
    const is_t was = now.z[7];
    t_fill(other, sizeof(other));
    CHECK(feed_large(&F, w, n, other) && F.nlarge == 0);             /* another version than that of the manifest: that is over */
    feed_redo(&F);
    CHECK(!F.making);
    CHECK(feed_large(&F, w, n, was.id) && feed_large(&F, w, n, was.id) && F.nlarge == 1);
    redo();
    CHECK(feed_find(&F, w, n, &e) && e.state == KRM_UNAVAILABLE && e.serial == 0 && F.nlarge == 1);
    /* it is said again as it is, among others; it has another version; it goes */
    CHECK(feed_say(&F, w, n, KRM_PRESENT, was.serial, was.size, was.id));
    say(8, KRM_PRESENT);
    make(true);
    CHECK(feed_find(&F, w, n, &e) && e.state == KRM_UNAVAILABLE && F.nlarge == 1);
    say(7, KRM_PRESENT);
    make(true);
    CHECK(feed_find(&F, w, n, &e) && e.state == KRM_PRESENT && F.nlarge == 0);
    /* while a set is coming it waits for the end of that; while a manifest is made, for another one */
    say(9, KRM_PRESENT);
    CHECK(feed_large(&F, w, n, now.z[7].id));
    feed_redo(&F);
    CHECK(!F.making);
    make(true);
    CHECK(feed_find(&F, w, n, &e) && e.state == KRM_UNAVAILABLE);
    say(9, KRM_PRESENT);
    feed_whole(&F);
    CHECK(feed_large(&F, w, name(10, w), now.z[10].id) && F.nlarge == 2);
    feed_redo(&F);
    make(true);
    CHECK(feed_find(&F, w, name(10, w), &e) && e.state == KRM_UNAVAILABLE);
    say(7, FEED_GONE);
    say(10, FEED_GONE);
    make(true);
    CHECK(F.nlarge == 0);
    same_as(&now);
    feed_free(&F);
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

/* the manifest that is made is not seen before it is whole, and the old one not any more: neither a zone nor a bucket is of one while others are of the other */
static void two_moments(void) {
    uint8_t w[64], id[KRM_ID_LEN];
    krm_entry_t e;
    uint32_t len;
    int rc;
    bool changed;
    memset(&now, 0, sizeof(now));
    CHECK(feed_start(&F, "f", 1, &G) && with_peers(1));
    for (unsigned i = 0; i < NAMES; i++) say(i, KRM_PRESENT);
    make(true);
    for (unsigned i = 0; i < NAMES; i++) say(i, KRM_PRESENT);
    memcpy(id, F.work->id[KRM_BUCKETS - 1], sizeof(id));
    feed_whole(&F);
    CHECK(feed_make(&F, &changed) == CTL_OK && F.making && F.next > 0 && F.next < KRM_BUCKETS && feed_serves(&F, "one"));
    for (unsigned i = 0; i < 50; i++) CHECK(feed_find(&F, w, name(i, w), &e) == CTL_ERR_BUSY);
    CHECK(!feed_bucket(&F, "one", id, &len, &rc) && rc == CTL_ERR_BUSY && !feed_bucket(&F, "one", F.work->id[0], &len, &rc) && rc == CTL_ERR_BUSY);
    while (F.making) CHECK(feed_make(&F, &changed) == CTL_OK);
    CHECK(!feed_bucket(&F, "one", id, &len, &rc) && rc == 0);
    memcpy(now.id, F.id, sizeof(now.id));
    same_as(&now);
    feed_free(&F);
}

/* What a peer hears of the time before it came, or before it came back: nothing; and the zones that leave are said, each once */
static unsigned g_left;
static char g_left_name[64];
static void zone_goes(void *arg, uint32_t feed, const uint8_t *n, size_t len) {
    CHECK(arg == &g_room && feed == F.number && len < sizeof(g_left_name));
    memcpy(g_left_name, n, len);
    g_left++;
}
static void back_again(void) {
    uint8_t first[KRM_ID_LEN], middle[KRM_ID_LEN], to[KRM_ID_LEN], out[4000], w[64];
    uint32_t left;
    ctl_when_t until;
    size_t n;
    memset(&now, 0, sizeof(now));
    g_left = 0;
    G.left = zone_goes;
    CHECK(feed_start(&F, "f", 1, &G) && with_peers(2));
    say(1, KRM_PRESENT);
    say(2, KRM_PRESENT);
    make(true);
    memcpy(first, F.id, sizeof(first));
    CHECK(feed_changes(&F, "two", first, out, sizeof(out), &n, to, &left, &until) && n == 0 && !feed_changes(&F, "three", first, out, sizeof(out), &n, to, &left, &until));
    CHECK(with_peers(1));
    say(3, KRM_PRESENT);                         /* two does not hear of 3, neither while it is there nor when it is gone */
    make(true);
    memcpy(middle, F.id, sizeof(middle));
    CHECK(with_peers(2) && !feed_serves(&F, "two"));
    say(3, FEED_GONE);
    say(4, KRM_PRESENT);
    say(5, FEED_GONE);                           /* (it never was there) */
    CHECK(g_left == 0);
    const uint64_t before = G.clock;
    make(true);
    CHECK(g_left == 1 && memcmp(g_left_name, w, name(3, w)) == 0);
    CHECK(feed_serves(&F, "two") && !feed_served(&F, "two", before) && feed_served(&F, "two", G.clock + 1) && feed_served(&F, "one", before));
    CHECK(!feed_changes(&F, "two", first, out, sizeof(out), &n, to, &left, &until) && !feed_changes(&F, "two", middle, out, sizeof(out), &n, to, &left, &until));
    CHECK(feed_changes(&F, "one", first, out, sizeof(out), &n, to, &left, &until) && n > 0 && memcmp(to, F.id, sizeof(to)) == 0);
    memcpy(middle, F.id, sizeof(middle));
    say(1, KRM_UNAVAILABLE);
    make(true);
    CHECK(feed_changes(&F, "two", middle, out, sizeof(out), &n, to, &left, &until) && n == name(1, w) + 1u && g_left == 1);
    G.left = NULL;
    feed_free(&F);
}

static void peers(void) {
    static uint8_t b[CTL_KCR_MAX];
    char *const P[] = { (char *)(uintptr_t)"one", (char *)(uintptr_t)"two" };
    ctl_kcr_t f;
    CHECK(feed_start(&F, "f", 1, &G) && !feed_has_peer(&F, "one"));
    for (unsigned n = 2; n > 0; n--) {
        CHECK(with_peers(n));
        CHECK(feed_has_peer(&F, "one") && feed_has_peer(&F, "two") == (n == 2) && !feed_has_peer(&F, "on") && !feed_has_peer(&F, ""));
        CHECK(!feed_serves(&F, "one"));          /* there is no manifest */
    }
    /* who is new hears of no manifest before the next whole set, also when one is made for another reason; who was there goes on */
    const uint8_t name[] = "\1a", id[KRM_ID_LEN] = { 1 };
    bool changed;
    size_t l;
    CHECK(feed_say(&F, name, 3, KRM_PRESENT, 1, 10, id));
    feed_whole(&F);
    while (F.making) CHECK(feed_make(&F, &changed) == CTL_OK);
    CHECK(feed_serves(&F, "one") && !feed_serves(&F, "two"));
    l = ctl_kcr_put_feed(b, 0, 1, "f", P, 2);
    CHECK(ctl_kcr_next(b, l, CTL_KCR_BACKEND, false, &f) > 0 && feed_peers(&F, &f) && feed_serves(&F, "one") && feed_has_peer(&F, "two") && !feed_serves(&F, "two"));
    CHECK(feed_large(&F, name, 3, id));
    feed_redo(&F);
    while (F.making) CHECK(feed_make(&F, &changed) == CTL_OK);
    CHECK(changed && !feed_serves(&F, "two") && feed_peers(&F, &f) && !feed_serves(&F, "two"));
    feed_whole(&F);
    while (F.making) CHECK(feed_make(&F, &changed) == CTL_OK);
    CHECK(!changed && feed_serves(&F, "one") && feed_serves(&F, "two") && !feed_serves(&F, "three"));
    feed_free(&F);
}

/* A peer that fetches a manifest whole gets all of it, however often the feed changes meanwhile; nobody else gets what is not there any more, and nothing is kept for longer than it is needed */
static unsigned kept(void) {
    unsigned n = 0;
    for (const feed_kept_t *k = F.kept; k; k = k->next) n++;
    return n;
}
static void some(unsigned n) {
    for (unsigned i = 0; i < n; i++) say((unsigned)(t_rand() % NAMES), t_rand() % 3 == 0 ? FEED_GONE : KRM_PRESENT);
    say(1, KRM_PRESENT);
    make(true);
}
static void fetches(void) {
    static set_t a, b;
    for (int mode = 0; mode < 3; mode++) {       /* a small feed; one whose buckets are in files; ... and the disk is full */
        g_room = mode < 2;
        memset(&now, 0, sizeof(now));
        CHECK(feed_start(&F, "f", 1, &G) && with_peers(2));
        for (unsigned i = 0; i < (mode ? NAMES : 1000); i++) say(i, KRM_PRESENT);
        make(true);
        a = now;
        CHECK((files() > 0) == (mode == 1));
        some(10);
        CHECK(kept() == 0 && !whole(&a, "one"));                          /* nobody has asked */
        a = now;
        feed_named(&F, "one", true, 100);
        CHECK(feed_look(&F, 100) == UINT64_MAX);
        for (int k = 0; k < 10; k++) some(50);
        CHECK(kept() > 100 && whole(&a, "one") && !whole(&a, "two") && whole(&now, "one") && whole(&now, "two"));
        /* the same zone again and again: what comes and goes meanwhile is of no use to anybody */
        const unsigned was = kept();
        for (int k = 0; k < 20; k++) some(0);
        CHECK(kept() <= was + 1);
        b = now;
        feed_named(&F, "two", true, 5 * CTL_SEC);
        some(300);
        CHECK(whole(&a, "one") && whole(&b, "two") && !whole(&b, "one") && !whole(&a, "two"));
        same_as(&now);
        /* it has to begin in time, and to go on */
        CHECK(feed_look(&F, 100 + FEED_BEGIN - 1) == 100 + FEED_BEGIN && whole(&a, "one"));
        feed_fetches(&F, "one", false, 100 + FEED_BEGIN - 1);
        CHECK(feed_look(&F, 5 * CTL_SEC + FEED_BEGIN) == 100 + FEED_BEGIN - 1 + FEED_NEXT && whole(&a, "one") && !whole(&b, "two") && kept() > 0);
        CHECK(with_peers(1) && feed_look(&F, 5 * CTL_SEC + FEED_BEGIN) != UINT64_MAX && whole(&a, "one"));       /* another list of the peers */
        CHECK(feed_look(&F, 100 + FEED_BEGIN - 1 + FEED_NEXT) == UINT64_MAX && !whole(&a, "one") && kept() == 0 && G.kept == 0);
        /* it can go on by changes: nothing more is kept, at once */
        feed_named(&F, "one", true, 0);
        some(100);
        CHECK(kept() > 0);
        feed_named(&F, "one", false, 0);
        CHECK(feed_look(&F, 0) == UINT64_MAX && kept() == 0 && G.kept == 0);
        some(100);
        CHECK(kept() == 0);
        /* no room: it is not there, and that is all */
        feed_fetches(&F, "one", false, 0);
        some(10);
        CHECK(kept() == 0);
        feed_fetches(&F, "one", true, 0);        /* (with the present root it begins too) */
        a = now;
        const size_t before = G.kept;
        G.kept = FEED_KEEP;
        g_room = 0;
        some(100);
        CHECK(!whole(&a, "one"));
        same_as(&now);
        G.kept -= FEED_KEEP - before;
        some(100);
        CHECK(kept() > 0);
        feed_free(&F);
        CHECK(G.kept == 0 && G.octets == 0 && files() == 0);
    }
}

int main(void) {
    printf("test_ctrl_feed\n");
    CHECK(mkdtemp(g_dir));
    RUN(change_octets);
    RUN(peers);
    RUN(two_moments);
    RUN(back_again);
    RUN(sets);
    RUN(large);
    RUN(in_files);
    RUN(bad_disk);
    RUN(fetches);
    RUN(large);
    CHECK(rmdir(g_dir) == 0);
    printf("test_ctrl_feed: all tests passed\n");
    return 0;
}
