/*
 * test_ctl_kcr.c - the frames of the feeds between the Backend and karidns-ctrl (src/ctl/ctl_kcr.c), against docs/kdctl1-spec.md 14.10.  Needs no crypto library.
 */
#include "ctl_kcr.h"
#include "ctl_test.h"

static uint8_t b[CTL_KCR_MAX + 1], g_id[48], g_has[48];
static const uint8_t ZONE[] = "\7example\4test";     /* 14 octets with the root label */
#define ZLEN 14
static size_t n;
static ctl_kcr_side_t from = CTL_KCR_BACKEND;
static ctl_kcr_t f;

static int next(size_t len) { return ctl_kcr_next(b, len, from, b[4] == CTL_KCR_HELLO, &f); }

/* The whole frame is taken, every shorter piece of it asks for more, what follows it does not matter, and it comes from one side and at one time only */
static void whole(void) {
    for (size_t k = 0; k < n; k += n > 2000 && k > 200 && k < n - 200 ? 997 : 1) {
        uint8_t *const p = malloc(k + 1);        /* (its end is seen by ASan) */
        memcpy(p, b, k);
        CHECK(ctl_kcr_next(p, k, from, b[4] == CTL_KCR_HELLO, &f) == 0);
        free(p);
    }
    b[n] = 0xff;
    CHECK(next(n + 1) == (int)n);
    CHECK(ctl_kcr_next(b, n, from, b[4] != CTL_KCR_HELLO, &f) == CTL_ERR);
    if (b[4] != CTL_KCR_HELLO) CHECK(ctl_kcr_next(b, CTL_KCR_HDR, from == CTL_KCR_BACKEND ? CTL_KCR_DAEMON : CTL_KCR_BACKEND, false, &f) == CTL_ERR);
    CHECK(next(n) == (int)n);
}
/* octet i as v: refused; as it was: taken */
#define BAD(i, v) do { const uint8_t was_ = b[i]; b[i] = (uint8_t)(v); CHECK(next(n) == CTL_ERR); b[i] = was_; CHECK(next(n) == (int)n); } while (0)
/* the length says v: refused from the header on */
#define BAD_LEN(v) do { uint8_t was_[4]; memcpy(was_, b + 8, 4); ctl_put32(b + 8, (uint32_t)(v)); CHECK(next(CTL_KCR_HDR) == CTL_ERR); memcpy(b + 8, was_, 4); CHECK(next(n) == (int)n); } while (0)

static void header(void) {
    from = CTL_KCR_BACKEND;
    n = ctl_kcr_put_hello(b);
    CHECK(n == 16 && memcmp(b, "KCR1\1\0\0\0\0\0\0\4\0\2\0\0", 16) == 0);
    whole();
    CHECK(f.version == CTL_KCR_VERSION);
    from = CTL_KCR_DAEMON;
    whole();
    for (int i = 0; i < 4; i++) {                /* the magic is looked at from the first octet on */
        b[i] ^= 1;
        CHECK(next((size_t)i) == 0 && next((size_t)i + 1) == CTL_ERR);
        b[i] ^= 1;
    }
    for (int i = 5; i < 8; i++) BAD(i, 1);
    BAD(14, 1); BAD(15, 1);
    BAD_LEN(3); BAD_LEN(5); BAD_LEN(0xffffffff);
    b[4] = 12;
    CHECK(ctl_kcr_next(b, n, CTL_KCR_BACKEND, false, &f) == CTL_ERR && ctl_kcr_next(b, n, CTL_KCR_DAEMON, false, &f) == CTL_ERR);
}

static void feeds(void) {
    char *peers[CTL_KCR_PEERS + 1], name[CTL_NAME_LEN];
    static char many[CTL_KCR_PEERS + 1][16];      /* ("p" and any int: gcc -Wformat-truncation) */
    for (int i = 0; i <= CTL_KCR_PEERS; i++) {
        snprintf(many[i], sizeof(many[i]), "p%d", i);
        peers[i] = many[i];
    }
    from = CTL_KCR_BACKEND;
    n = ctl_kcr_put_feed(b, 15, 0x0102030405060708ULL, "customers", peers, 2);
    CHECK(n == 12 + 12 + 3 * 64);
    whole();
    CHECK(f.type == CTL_KCR_FEED && f.feed == 15 && f.npeers == 2 && f.def == 0x0102030405060708ULL && strcmp(f.name, "customers") == 0);
    ctl_kcr_peer(&f, 1, name);
    CHECK(strcmp(name, "p1") == 0);
    BAD(13, 16);                                 /* its number */
    BAD(15, 1); BAD(15, 3); BAD(14, 1);          /* another count than there are names */
    BAD(24, 0); BAD(24, ' '); BAD(24 + 63, 'x'); BAD(24 + 64, 0); BAD(24 + 128, '\n');
    BAD_LEN(12 + 63); BAD_LEN(12 + 64 * 65 + 1);
    n = ctl_kcr_put_feed(b, 0, 1, "x", peers, CTL_KCR_PEERS);
    whole();
    CHECK(ctl_kcr_put_feed(b, 0, 1, "x", peers, CTL_KCR_PEERS + 1) == 0 && ctl_kcr_put_feed(b, 16, 1, "x", peers, 1) == 0 && ctl_kcr_put_feed(b, 0, 1, "a b", peers, 1) == 0);
    peers[0] = "";
    CHECK(ctl_kcr_put_feed(b, 0, 1, "x", peers, 1) == 0);
    n = ctl_kcr_put_feed(b, 0, 0, "x", peers, 0);
    whole();
    CHECK(f.npeers == 0);
    n = ctl_kcr_put_feeds(b, 16);
    whole();
    CHECK(f.type == CTL_KCR_FEEDS_ARE && f.feed == 16);
    BAD(13, 17); BAD(14, 1);
    n = ctl_kcr_put_complete(b, 3);
    whole();
    CHECK(f.type == CTL_KCR_COMPLETE && f.feed == 3);
    BAD(13, 16); BAD(15, 1);
}

static void zones(void) {
    from = CTL_KCR_BACKEND;
    n = ctl_kcr_put_zone(b, 2, ZONE, ZLEN, 7, 0x100000001ULL, g_id);
    CHECK(n == 12 + 64 + ZLEN);
    whole();
    CHECK(f.type == CTL_KCR_ZONE && f.feed == 2 && f.state == 0 && f.serial == 7 && f.size == 0x100000001ULL && memcmp(f.id, g_id, 48) == 0 && f.zone_len == ZLEN && memcmp(f.zone, ZONE, ZLEN) == 0);
    BAD(13, 16); BAD(14, 1); BAD(14, 2); BAD(15, 1);
    BAD(12 + 64, 6); BAD(12 + 64, 8); BAD(12 + 64, 64); BAD(12 + 65, 'E'); BAD(12 + 64 + ZLEN - 1, 1);      /* the name */
    BAD_LEN(64); BAD_LEN(64 + 256);
    n = ctl_kcr_put_zone(b, 2, ZONE, ZLEN, 7, 9, NULL);
    whole();
    CHECK(f.state == 1 && f.serial == 0 && f.size == 0);
    BAD(14, 0); BAD(19, 1); BAD(27, 1); BAD(75, 1);
    n = ctl_kcr_put_zone(b, 0, (const uint8_t *)"", 1, 0, 1, g_id);       /* the root */
    whole();
    n = ctl_kcr_put_gone(b, 2, ZONE, ZLEN);
    whole();
    CHECK(f.type == CTL_KCR_GONE && f.feed == 2 && f.zone_len == ZLEN);
    BAD(13, 16); BAD(15, 1); BAD(16, 0); BAD_LEN(4); BAD_LEN(4 + 256);
}

static void streams(void) {
    from = CTL_KCR_BACKEND;
    for (uint8_t k = CTL_KCR_WHOLE; k <= CTL_KCR_KRD1; k++) {
        n = ctl_kcr_put_begin(b, 0x0102030405060708ULL, k, k ? 77 : CTL_AGE_NONE);
        whole();
        CHECK(f.type == CTL_KCR_BEGIN && f.token == 0x0102030405060708ULL && f.kind == k && f.age == (k ? 77 : CTL_AGE_NONE));
    }
    BAD(20, 2); BAD(21, 1); BAD(23, 1); BAD_LEN(8); BAD_LEN(15); BAD_LEN(17);
    n = ctl_kcr_put_data(b, 5, CTL_KCR_DATA_MAX);
    CHECK(n == CTL_KCR_MAX);
    whole();
    CHECK(f.type == CTL_KCR_DATA && f.token == 5 && f.len == CTL_KCR_DATA_MAX && f.data == b + 20);
    BAD_LEN(8); BAD_LEN(8 + CTL_KCR_DATA_MAX + 1);
    n = ctl_kcr_put_end(b, 5, CTL_KCR_OK, 77, g_id);
    whole();
    CHECK(f.type == CTL_KCR_END && f.token == 5 && f.state == CTL_KCR_OK && f.size == 77 && memcmp(f.id, g_id, 48) == 0);
    BAD(20, 1); BAD(20, 3); BAD(21, 1); BAD(23, 1); BAD(31, 0); BAD_LEN(67);
    n = ctl_kcr_put_end(b, 5, CTL_KCR_NOT_THERE, 77, g_id);
    whole();
    CHECK(f.state == CTL_KCR_NOT_THERE && f.size == 0);
    BAD(20, 0); BAD(31, 1); BAD(79, 1);
    from = CTL_KCR_DAEMON;
    n = ctl_kcr_put_want(b, 6, 3, ZONE, ZLEN, g_id, g_has);
    CHECK(n == 12 + 112 + ZLEN);
    whole();
    CHECK(f.type == CTL_KCR_WANT && f.token == 6 && f.feed == 3 && memcmp(f.id, g_id, 48) == 0 && memcmp(f.has, g_has, 48) == 0 && f.zone_len == ZLEN);
    BAD(21, 16); BAD(22, 1); BAD(27, 1); BAD(12 + 112, 3); BAD_LEN(112); BAD_LEN(112 + 256);
    n = ctl_kcr_put_want(b, 6, 3, ZONE, ZLEN, g_id, NULL);
    whole();
    CHECK(ctl_is_zero(f.has, 48));
    n = ctl_kcr_put_cancel(b, 6);
    whole();
    CHECK(f.type == CTL_KCR_CANCEL && f.token == 6);
    BAD_LEN(7);
}

/* how old, and from which version there is a difference */
static void ages(void) {
    from = CTL_KCR_BACKEND;
    n = ctl_kcr_put_age(b, 3, 0x01020304);
    whole();
    CHECK(f.type == CTL_KCR_AGE && f.feed == 3 && f.age == 0x01020304);
    CHECK(f.mark == 0);
    BAD(13, 16); BAD(14, 1); BAD(15, 1); BAD_LEN(4); BAD_LEN(8); BAD_LEN(13);
    n = ctl_kcr_put_age_at(b, 3, 100000, 100000);                        /* (0 is said only where the zones begin) */
    whole();
    CHECK(f.age == 1 && ctl_when_marked(100000, 0, f.age, f.mark, CTL_MARK32) == 100000);
    n = ctl_kcr_put_age_at(b, 3, 100000, CTL_WHEN_NEVER);
    whole();
    CHECK(f.age == CTL_AGE_NONE && f.mark == 0);
    n = ctl_kcr_put_age(b, 3, CTL_AGE_NONE);
    whole();
    CHECK(f.age == CTL_AGE_NONE);
    n = ctl_kcr_put_old(b, 3, ZONE, ZLEN, 77);
    CHECK(n == 12 + 8 + ZLEN);
    whole();
    CHECK(f.type == CTL_KCR_OLD && f.feed == 3 && f.state == 1 && f.age == 77 && f.zone_len == ZLEN && memcmp(f.zone, ZONE, ZLEN) == 0);
    BAD(13, 16); BAD(14, 0); BAD(14, 2); BAD(15, 1); BAD(20, 6); BAD(21, 'E'); BAD_LEN(8); BAD_LEN(8 + 256);
    n = ctl_kcr_put_old(b, 3, ZONE, ZLEN, CTL_AGE_NONE);
    whole();
    CHECK(f.state == 0 && f.age == 0);
    BAD(16, 1); BAD(19, 1);
    n = ctl_kcr_put_old(b, 3, ZONE, ZLEN, CTL_AGE_MAX);
    whole();
    BAD(19, 0xff);                               /* (one that nobody has confirmed cannot be named) */
    n = ctl_kcr_put_diff(b, 3, ZONE, ZLEN, g_has, g_id, 0x100000001ULL);
    CHECK(n == 12 + 108 + ZLEN);
    whole();
    CHECK(f.type == CTL_KCR_DIFF && f.feed == 3 && memcmp(f.has, g_has, 48) == 0 && memcmp(f.id, g_id, 48) == 0 && f.size == 0x100000001ULL && f.zone_len == ZLEN);
    BAD(13, 16); BAD(14, 1); BAD(15, 1); BAD(120, 6); BAD_LEN(108); BAD_LEN(108 + 256);
    n = ctl_kcr_put_diff(b, 3, ZONE, ZLEN, g_has, g_id, 1);
    BAD(119, 0);                                 /* (without a size there are no ids) */
    n = ctl_kcr_put_diff(b, 3, ZONE, ZLEN, g_has, g_id, 0);
    whole();
    CHECK(f.size == 0 && ctl_is_zero(f.has, 48) && ctl_is_zero(f.id, 48));
    BAD(16, 1); BAD(111, 1);
    n = ctl_kcr_put_diff(b, 3, ZONE, ZLEN, g_id, g_id, 5);
    CHECK(ctl_kcr_next(b, n, from, false, &f) == CTL_ERR);
}

/* ctl_age.h: at its ends, and what a mistake there would do */
static void moments(void) {
    const int64_t now = 10000;                   /* the host has just started: everything that is older than 10 s is in front of 0 */
    CHECK(ctl_when(now, 3600) == -3590000 && ctl_age(now, ctl_when(now, 3600)) == 3600 && ctl_when(now, 3600) < ctl_when(now, 3599));
    CHECK(ctl_when(now, CTL_AGE_MAX) < 0 && ctl_age(now, ctl_when(now, CTL_AGE_MAX)) == CTL_AGE_MAX && ctl_when(now, CTL_AGE_MAX) > CTL_WHEN_NEVER);
    CHECK(ctl_when(now, CTL_AGE_NONE) == CTL_WHEN_NEVER && ctl_age(now, CTL_WHEN_NEVER) == CTL_AGE_NONE && ctl_age(INT64_MAX, CTL_WHEN_NEVER) == CTL_AGE_NONE);
    CHECK(ctl_age(now, now) == 0 && ctl_age(now, now + 5000) == 0 && ctl_age(now, now - 1) == 1 && ctl_age(now, now - 1000) == 1 && ctl_age(now, now - 1001) == 2);
    CHECK(ctl_age(INT64_MAX, CTL_WHEN_NEVER + 1) == CTL_AGE_MAX);
    /* a moment that goes to another process of the host as its age and its mark is the same one there, however long it was under way: before the start of the host too, and where the marks begin again */
    for (int i = 0; i < 200000; i++) {
        const uint32_t mod = i & 1 ? CTL_MARK32 : CTL_MARK24;
        const int64_t sent = 1 + (int64_t)(t_rand() % (i % 3 ? 100000 : 1ull << 40)), when = sent - (int64_t)(t_rand() % (i % 5 ? 5000 : 1ull << 35)), under_way = (int64_t)(t_rand() % (i % 7 ? 3000 : mod - CTL_MARK_AHEAD - 2000));
        const uint32_t age = ctl_age(sent, when), mark = ctl_when_mark(sent, when, mod);
        CHECK(mark && ctl_when_marked(sent + under_way, 0, age, mark, mod) == when && ctl_when_marked(sent + under_way, 0, age ? age : 1, mark, mod) == when);
        CHECK(ctl_when_marked(sent, sent - 7, age, 0, mod) == ctl_when(sent - 7, age));
    }
    /* the clock of the reader is behind that of the writer: the moment is just now there, as far as the age lets it be, also where the marks begin again */
    for (int i = 0; i < 200000; i++) {
        const uint32_t mod = i & 1 ? CTL_MARK32 : CTL_MARK24;
        const int64_t sent = i % 3 ? (int64_t)mod * (int64_t)(t_rand() % 5) + (int64_t)(t_rand() % 8000) - 1000 : (int64_t)(t_rand() % (1ull << 40)), when = sent - (int64_t)(i % 5 ? t_rand() % 3 : t_rand() % 5000);
        const int64_t behind = i % 7 ? 1 + (int64_t)(t_rand() % 5) : 1 + (int64_t)(t_rand() % 5000);
        const uint32_t age = ctl_age(sent, when) ? ctl_age(sent, when) : 1, mark = ctl_when_mark(sent, when, mod);
        const ctl_when_t most = ctl_when(sent - behind, age - 1);
        CHECK(ctl_when_marked(sent - behind, 0, age, mark, mod) == ctl_when_most(when, most) && most >= when - behind);
    }
    CHECK(ctl_when_marked(5, 5, CTL_AGE_NONE, 3, CTL_MARK32) == CTL_WHEN_NEVER && ctl_when_mark(5, CTL_WHEN_NEVER, CTL_MARK32) == 0 && ctl_when_mark(5, 7, CTL_MARK32) == ctl_when_mark(5, 5, CTL_MARK32));
    CHECK(ctl_when_later(CTL_WHEN_NEVER, -5) == -5 && ctl_when_later(7, -5) == 7);
    CHECK(ctl_when_most(7, -5) == -5 && ctl_when_most(-5, 7) == -5 && ctl_when_most(CTL_WHEN_NEVER, 7) == CTL_WHEN_NEVER && ctl_when_most(7, CTL_WHEN_NEVER) == CTL_WHEN_NEVER);
    /* the order of two moments: never is not later than anything, and is no number */
    CHECK(ctl_when_after(5001, 2000, 3000) && !ctl_when_after(5000, 2000, 3000) && ctl_when_after(-1000, 2000, -3001) && !ctl_when_after(-1001, 2000, -3001));
    CHECK(ctl_when_after(-5, CTL_WHEN_NEVER, 3000) && !ctl_when_after(CTL_WHEN_NEVER, -5, 3000) && !ctl_when_after(CTL_WHEN_NEVER, -5, -3001) && !ctl_when_after(CTL_WHEN_NEVER, ctl_when(now, CTL_AGE_MAX), -3001));
    CHECK(!ctl_when_after(CTL_WHEN_NEVER, CTL_WHEN_NEVER, 3000) && ctl_when_after(CTL_WHEN_NEVER, CTL_WHEN_NEVER, -3001));
    /* it stops only when nobody makes it anew: a chain of three, and each one waits half a second longer than a second */
    ctl_when_t w = ctl_when(0, 0);
    for (int i = 1; i <= 3; i++) w = ctl_when(i * 1500, ctl_age(i * 1500, w));
    CHECK(w <= 0 && w > -3000);
    /* the clock of the wall: never 0, which would be "it does not expire" */
    const time_t wall = 1800000000;
    CHECK(ctl_when_wall(now, now, wall) == wall && ctl_when_wall(now, now - 1000, wall) == wall - 1 && ctl_when_wall(now, ctl_when(now, 0x80000000u), wall) == 1);
    CHECK(ctl_when_wall(now, CTL_WHEN_NEVER, wall) == 1 && ctl_when_wall(now, now, 0) == 1 && ctl_when_wall(now, now, -5) == 1 && ctl_when_wall(now, ctl_when(now, (uint32_t)wall), wall) == 1);
    CHECK(ctl_when_stored(now, 0, wall) == CTL_WHEN_NEVER && ctl_when_stored(now, -1, wall) == CTL_WHEN_NEVER && ctl_when_stored(now, wall + 86400, wall) == now && ctl_when_stored(now, wall, wall) == now);
    CHECK(ctl_when_stored(now, wall - 100, wall) == now - 100000 && ctl_age(now, ctl_when_stored(now, 1, (time_t)1 << 40)) == CTL_AGE_MAX);
    /* which upstream may take the place of another one */
    const ctl_when_t have = ctl_when(now, 60);
    CHECK(ctl_when_takes(now, 0, false, false, now) && ctl_when_takes(now, 5000, true, false, now) && ctl_when_takes(now, 5000, false, false, CTL_WHEN_NEVER));
    CHECK(!ctl_when_takes(now, CTL_AGE_NONE, true, true, have) && !ctl_when_takes(now, 60, false, false, have) && !ctl_when_takes(now, 57, false, false, have) && ctl_when_takes(now, 56, false, false, have));
    CHECK(ctl_when_takes(now, 63, false, true, have) && !ctl_when_takes(now, 64, false, true, have) && !ctl_when_takes(now, CTL_AGE_MAX, false, true, have));
    /* two that have lost their origin never both take from each other, whatever they have and however long the way is */
    for (int i = 0; i < 100000; i++) {
        const ctl_when_t a = -(int64_t)(t_rand() % 100000), b = -(int64_t)(t_rand() % 100000);
        const int64_t late = (int64_t)(t_rand() % 2000);         /* the answer was made so long after the question */
        const bool ab = ctl_when_takes(now, ctl_age(now + late, b), false, false, a), ba = ctl_when_takes(now, ctl_age(now + late, a), false, false, b);
        CHECK(!(ab && ba) && (!ab || b > a) && (!ba || a > b));
    }
}

int main(void) {
    printf("test_ctl_kcr\n");
    t_fill(g_id, sizeof(g_id));
    t_fill(g_has, sizeof(g_has));
    RUN(header);
    RUN(feeds);
    RUN(zones);
    RUN(streams);
    RUN(ages);
    RUN(moments);
    printf("PASS: test_ctl_kcr\n");
    return 0;
}
