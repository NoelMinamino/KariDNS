/*
 * test_ctrl_ages.c - the zones that are older than their feed (src/ctrld/ctrl_ages.c): against a table that is looked through one by one.
 */
#include <stdio.h>
#include <stdlib.h>

#include "../src/ctrld/ctrl_ages.h"
#include "ctl_test.h"

#define NAMES 400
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
    size_t n = 0, l, pl = 0;
    const uint8_t *was = NULL;
    for (unsigned i = 0; i < NAMES; i++) {
        ctl_when_t w = 12345;
        n += T[i].in;
        CHECK(ages_find(a, T[i].w, T[i].n, &w) == T[i].in && w == (T[i].in ? T[i].when : 12345));
        size_t behind = 0;
        for (size_t k = 0; k < a->n; k++) {
            const uint8_t *const p = ages_name(a, k, &l);
            behind += cmp(p, l, T[i].w, T[i].n) <= 0;
        }
        if (i % 16 == 0) CHECK(ages_behind(a, T[i].w, T[i].n) == behind);
    }
    CHECK(a->n == n);
    for (size_t k = 0; k < a->n; k++) {
        const uint8_t *const p = ages_name(a, k, &l);
        CHECK(!was || cmp(was, pl, p, l) < 0);
        was = p;
        pl = l;
    }
}

static void merges(void) {
    ages_t a = { .n = 0 };
    ages_news_t w = { .said = { .n = 0 } };
    names();
    for (int round = 0; round < 400; round++) {
        for (unsigned k = (unsigned)(t_rand() % (round % 7 == 0 ? 900 : 20)); k > 0; k--) {
            const unsigned i = (unsigned)(t_rand() % NAMES);
            T[i].in = t_rand() % 3 != 0;
            T[i].when = (ctl_when_t)(t_rand() % 1000000) - 500000;
            CHECK(ages_say(&w, T[i].w, T[i].n, T[i].in ? T[i].when : CTL_WHEN_NEVER));
        }
        ages_t b;
        CHECK(ages_merge(&a, &w, &b) && w.said.n == 0 && !w.said.b);
        ages_free(&a);
        a = b;
        right(&a);
    }
    ages_free(&a);
}

/* page by page to another server: the same names, and no zone is younger there than here */
static void pages(void) {
    ages_t a = { .n = 0 }, b = { .n = 0 };
    ages_news_t w = { .said = { .n = 0 } };
    static uint8_t p[3000];
    const int64_t now = 700000;
    names();
    for (unsigned i = 0; i < NAMES; i++) CHECK(ages_say(&w, T[i].w, T[i].n, (ctl_when_t)(t_rand() % 1000000) - 500000));
    CHECK(ages_merge(&(ages_t){ .n = 0 }, &w, &a) && a.n == NAMES);
    unsigned n = 0;
    size_t len, l;
    uint8_t last[256];
    size_t last_len = 0;
    for (size_t i = 0; i < a.n; n++) {
        const size_t cap = 300 + t_rand() % 2700, from = i;
        CHECK(!n || ages_behind(&a, last, last_len) == i);       /* (the cursor is the last name) */
        CHECK((len = ages_write(&a, &i, now, p, cap)) > 0 && len <= cap && i > from && ages_read(&b, p, len, now - 40) == 1);
        const uint8_t *const e = ages_name(&a, i - 1, &l);
        memcpy(last, e, last_len = l);
        if (i < a.n && ages_name(&a, i, &l)) CHECK(len + l + 4 > cap);     /* (it was full) */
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
    size_t i = 0;
    CHECK(ages_add(&a, (const uint8_t *)"\1x", 3, -500) == 1 && ages_write(&a, &i, 0, o, 6) == 0 && i == 0 && ages_write(&a, &i, 0, o, 7) == 7 && ctl_get32(o + 3) == 1);
    i = 0;
    CHECK(ages_write(&a, &i, 1000, o, 64) == 7 && ctl_get32(o + 3) == 2);
    ages_free(&a);
}

int main(void) {
    printf("test_ctrl_ages:\n");
    RUN(merges);
    RUN(pages);
    RUN(hostile);
    printf("test_ctrl_ages: all tests passed\n");
    return 0;
}
