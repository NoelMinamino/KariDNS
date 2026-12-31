/*
 * test_ctrl_ages.c - the zones that are older than their feed (src/ctrld/ctrl_ages.c): against a table that is looked through one by one.
 */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#include "../src/ctrld/ctrl_ages.h"
#include "ctl_test.h"

#define NAMES 3000
static struct { uint8_t w[256]; size_t n; bool in; ctl_when_t when; } T[NAMES];

static void names(void) {                        /* different ones, some the beginning of others */
    for (unsigned i = 0; i < NAMES; i++) {
        char a[64];
        const int k = snprintf(a, sizeof(a), i % 3 ? "z%u" : "%u-longer-one", i / 3);
        T[i].w[0] = (uint8_t)k;
        memcpy(T[i].w + 1, a, (size_t)k);
        memcpy(T[i].w + 1 + k, i % 3 == 2 ? "\4test" : "\2de", i % 3 == 2 ? 6 : 4);
        T[i].n = 1 + (size_t)k + (i % 3 == 2 ? 6 : 4);
    }
}
static int cmp(const uint8_t *a, size_t an, const uint8_t *b, size_t bn) {
    const int c = memcmp(a, b, an < bn ? an : bn);
    return c ? c : (int)an - (int)bn;
}

/* the list is what the table has */
static void right(const ages_t *a) {
    static uint8_t was[256];
    size_t n = 0, l, pl = 0;
    ctl_when_t w;
    for (unsigned i = 0; i < NAMES; i++) {
        w = 12345;
        n += T[i].in;
        CHECK(ages_find(a, T[i].w, T[i].n, &w) == T[i].in && w == (T[i].in ? T[i].when : 12345));
        if (i % 16) continue;
        ages_at_t at = { 0, 0 };                 /* the first one behind it, looked for one by one */
        for (ages_at_t k = at; !ages_end(a, k); at = k) {
            const uint8_t *const p = ages_next(a, &k, &l, &w);
            if (cmp(p, l, T[i].w, T[i].n) > 0) break;
        }
        const ages_at_t b = ages_behind(a, T[i].w, T[i].n);
        CHECK(b.piece == at.piece && b.at == at.at);
    }
    CHECK(a->n == n);
    size_t k = 0, octets = 0;
    for (size_t i = 0; i < a->np; i++) {
        CHECK(a->p[i]->n > 0 && a->p[i]->len <= sizeof(a->p[i]->b) && a->p[i]->last < a->p[i]->len);
        octets += a->p[i]->len;
        k += a->p[i]->n;
    }
    CHECK(k == n && a->np <= 1 + 8 * octets / AGES_PIECE);                /* (no piece stays that has nearly nothing) */
    k = 0;
    for (ages_at_t i = { 0, 0 }; !ages_end(a, i); k++) {
        const uint8_t *const p = ages_next(a, &i, &l, &w);
        CHECK(k == 0 || cmp(was, pl, p, l) < 0);
        memcpy(was, p, pl = l);
    }
    CHECK(k == n);
    if (n) CHECK(cmp(ages_last(a, &l), l, was, pl) == 0);
}

/* what is said goes in, in slices of any size; the lists from before stay what they were */
static void changes(void) {
    ages_t a = { .n = 0 }, before = { .n = 0 };
    ages_news_t w = { .done = 0 };
    static struct { bool in; ctl_when_t when; } was[NAMES];
    names();
    for (int round = 0; round < 1500; round++) {
        const unsigned kind = (unsigned)(t_rand() % 3);                   /* more and more; fewer and fewer; any */
        for (unsigned k = (unsigned)(t_rand() % (round % 7 == 0 ? 3 * NAMES : 20)); k > 0; k--) {
            const unsigned i = (unsigned)(t_rand() % NAMES);
            T[i].in = t_rand() % 8 < (kind == 0 ? 7 : kind == 1 ? 1 : 4);
            T[i].when = (ctl_when_t)(t_rand() % 1000000) - 500000;
            CHECK(ages_say(&w, T[i].w, T[i].n, T[i].in ? T[i].when : CTL_WHEN_NEVER));
        }
        while (ages_wait(&w)) {
            const size_t n = 1 + t_rand() % 300, wait = ages_wait(&w);
            CHECK(ages_take(&a, &w, n) && ages_wait(&w) == (n < wait ? wait - n : 0));
        }
        CHECK(w.said.n == 0 && !w.said.p);
        right(&a);
        if (round % 5) continue;
        for (unsigned i = 0; i < NAMES; i++) {
            const bool in = T[i].in;
            const ctl_when_t when = T[i].when;
            T[i].in = was[i].in, T[i].when = was[i].when;
            was[i].in = in, was[i].when = when;
        }
        right(&before);
        for (unsigned i = 0; i < NAMES; i++) T[i].in = was[i].in, T[i].when = was[i].when;
        ages_free(&before);
        CHECK(ages_copy(&a, &before) && ages_octets(&a) + ages_octets(&before) < 2 * a.np * AGES_PIECE / 2 + (a.np + 40) * 40);
    }
    ages_free(&a);
    ages_free(&before);
}

/* page by page to another server: the same names, and no zone is younger there than here */
static void pages(void) {
    ages_t a = { .n = 0 }, b = { .n = 0 };
    ages_news_t w = { .done = 0 };
    static uint8_t p[3000];
    const uint8_t *e;
    const int64_t now = 700000;
    names();
    for (unsigned i = 0; i < NAMES; i++) CHECK(ages_say(&w, T[i].w, T[i].n, (ctl_when_t)(t_rand() % 1000000) - 500000));
    CHECK(ages_take(&a, &w, NAMES) && a.n == NAMES);
    unsigned n = 0;
    size_t len, l;
    uint8_t last[256];
    size_t last_len = 0;
    for (ages_at_t i = { 0, 0 }; !ages_end(&a, i); n++) {
        const size_t cap = 300 + t_rand() % 2700;
        const ages_at_t from = n ? ages_behind(&a, last, last_len) : i;
        CHECK(from.piece == i.piece && from.at == i.at);                 /* (the cursor is the last name) */
        CHECK((len = ages_write(&a, &i, now, p, cap, &e, &l)) > 0 && len <= cap && ages_read(&b, p, len, now - 40) == 1);
        memcpy(last, e, last_len = l);
        ctl_when_t when;
        ages_at_t k = i;
        if (!ages_end(&a, i) && ages_next(&a, &k, &l, &when)) CHECK(len + l + 4 > cap);      /* (it was full) */
    }
    CHECK(b.n == a.n && n > 3);
    for (unsigned i = 0; i < NAMES; i++) {
        ctl_when_t x, y;
        CHECK(ages_find(&a, T[i].w, T[i].n, &x) && ages_find(&b, T[i].w, T[i].n, &y) && y <= x && y > x - 1040);
    }
    ages_free(&a);
    ages_free(&b);
}

static void hostile(void) {
    static const struct { const char *p; size_t n; int r; } P[] = {
        { "\1a\0\0\0\0\5", 7, 1 }, { "\1a\0\0\0\0", 6, 0 }, { "\1a\0", 3, 0 }, { "\1a", 2, 0 }, { "\77a\0\0\0\0\5", 7, 0 }, { "\1A\0\0\0\0\5", 7, 0 }, { "\1a\0\xff\xff\xff\xff", 7, 0 },
        { "\1a\0\xff\xff\xff\xfe", 7, 1 }, { "\1b\0\0\0\0\5\1a\0\0\0\0\5", 14, 0 }, { "\1a\0\0\0\0\5\1a\0\0\0\0\5", 14, 0 }, { "\1a\0\0\0\0\5\1b\0\0\0\0\5", 14, 1 }, { "\0\0\0\0\5", 5, 1 }, { "", 0, 1 } };
    for (unsigned i = 0; i < sizeof(P) / sizeof(P[0]); i++) {
        ages_t a = { .n = 0 };
        uint8_t *const p = malloc(P[i].n + 1);           /* (its end is the end of the memory) */
        CHECK(p);
        memcpy(p, P[i].p, P[i].n);
        const int r = ages_read(&a, p, P[i].n, 0);
        if (r != P[i].r) printf("page %u: %d\n", i, r);
        CHECK(r == P[i].r);
        free(p);
        ages_free(&a);
    }
    /* a second page has to go on behind the first one */
    ages_t a = { .n = 0 };
    CHECK(ages_read(&a, (const uint8_t *)"\1m\0\0\0\0\5", 7, 0) == 1 && ages_read(&a, (const uint8_t *)"\1m\0\0\0\0\5", 7, 0) == 0 && ages_read(&a, (const uint8_t *)"\1c\0\0\0\0\5", 7, 0) == 0);
    CHECK(ages_read(&a, (const uint8_t *)"\1n\0\0\0\0\5", 7, 0) == 1 && a.n == 2);
    ages_free(&a);
    uint8_t big[600];
    memset(big, 1, sizeof(big));                 /* a name that has no end */
    CHECK(ages_read(&a, big, sizeof(big), 0) == 0);
    ages_free(&a);
    /* what is given out begins at the present moment: 1 s later it is 1 s older */
    uint8_t o[64];
    const uint8_t *e;
    size_t l;
    ages_at_t i = { 0, 0 };
    CHECK(ages_add(&a, (const uint8_t *)"\1x", 3, -500) == 1 && ages_write(&a, &i, 0, o, 6, &e, &l) == 0 && !e && i.at == 0 && ages_write(&a, &i, 0, o, 7, &e, &l) == 7 && e && ages_end(&a, i) && ctl_get32(o + 3) == 1);
    i = (ages_at_t){ 0, 0 };
    CHECK(ages_write(&a, &i, 1000, o, 64, &e, &l) == 7 && ctl_get32(o + 3) == 2);
    ages_free(&a);
}

/* 1,000,000 zones with names of 60 octets: how much memory that takes, and how long a slice */
static double now_s(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}
static void million(void) {
    enum { N = 1000000 };
    ages_t in_order = { .n = 0 }, any = { .n = 0 }, next;
    ages_news_t w = { .done = 0 };
    uint8_t name[60];
    memset(name, 'x', sizeof(name));
    name[0] = 53;
    memcpy(name + 54, "\4test", 6);
    for (unsigned i = 0; i < 2 * N; i++) {
        char t[16];
        snprintf(t, sizeof(t), "%07u", i < N ? i : (unsigned)((i * 7919ull) % N));
        memcpy(name + 1, t, 7);
        if (i < N) CHECK(ages_add(&in_order, name, sizeof(name), 5) == 1);
        else CHECK(ages_say(&w, name, sizeof(name), 5));
    }
    double most = 0, all = now_s();
    while (ages_wait(&w)) {
        const double t = now_s();
        CHECK(ages_take(&any, &w, AGES_SLICE));
        if (now_s() - t > most) most = now_s() - t;
    }
    all = now_s() - all;
    CHECK(any.n == N && in_order.n == N && ages_octets(&in_order) < 70u << 20 && ages_octets(&any) < 140u << 20);
    CHECK(ages_copy(&any, &next) && ages_set(&next, name, sizeof(name), 7));
    const size_t own = ages_octets(&any) + ages_octets(&next);
    ages_free(&next);
    printf("    in order %zu MiB, said in any order %zu MiB, another list with one zone changed %zu KiB more; %.2f s in all, %.1f ms a slice at most\n", ages_octets(&in_order) >> 20, ages_octets(&any) >> 20, (own - ages_octets(&any)) >> 10, all, most * 1e3);
    CHECK(own - ages_octets(&any) < 200u << 10);
    ages_free(&any);
    ages_free(&in_order);
}

int main(void) {
    printf("test_ctrl_ages:\n");
    RUN(changes);
    RUN(million);
    RUN(pages);
    RUN(hostile);
    printf("test_ctrl_ages: all tests passed\n");
    return 0;
}
