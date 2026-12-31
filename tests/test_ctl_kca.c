/*
 * test_ctl_kca.c - the frames of the zones that a server takes from others, between karidns-ctrl and the Backend (src/ctl/ctl_kca.c), against docs/kdctl1-spec.md 14.11.  Needs no crypto
 * library.
 */
#include "ctl_kca.h"
#include "ctl_test.h"

static uint8_t b[CTL_KCA_MAX + 1], g_id[48], g_has[48];
static const uint8_t ZONE[] = "\7example\4test";     /* 14 octets with the root label */
#define ZLEN 14
static size_t n;
static ctl_kca_side_t from = CTL_KCA_BACKEND;
static ctl_kca_t f;

static int next(size_t len) { return ctl_kca_next(b, len, from, b[4] == CTL_KCA_HELLO, &f); }

/* The whole frame is taken, every shorter piece of it asks for more, what follows it does not matter, and it comes from one side and at one time only */
static void whole(void) {
    CHECK(n > CTL_KCA_HDR && ctl_get32(b + 8) == n - CTL_KCA_HDR);
    for (size_t k = 0; k < n; k += n > 2000 && k > 200 && k < n - 200 ? 997 : 1) {
        uint8_t *const p = malloc(k + 1);        /* (its end is seen by ASan) */
        memcpy(p, b, k);
        CHECK(ctl_kca_next(p, k, from, b[4] == CTL_KCA_HELLO, &f) == 0);
        free(p);
    }
    b[n] = 0xff;
    CHECK(next(n + 1) == (int)n);
    CHECK(ctl_kca_next(b, n, from, b[4] != CTL_KCA_HELLO, &f) == CTL_ERR);
    if (b[4] != CTL_KCA_HELLO) CHECK(ctl_kca_next(b, CTL_KCA_HDR, from == CTL_KCA_BACKEND ? CTL_KCA_DAEMON : CTL_KCA_BACKEND, false, &f) == CTL_ERR);
    CHECK(next(n) == (int)n);
}
/* octet i of the body as v: refused; as it was: taken */
#define BAD(i, v) do { const uint8_t was_ = b[12 + (i)]; b[12 + (i)] = (uint8_t)(v); CHECK(next(n) == CTL_ERR); b[12 + (i)] = was_; CHECK(next(n) == (int)n); } while (0)
/* the length says v: refused from the header on */
#define BAD_LEN(v) do { uint8_t was_[4]; memcpy(was_, b + 8, 4); ctl_put32(b + 8, (uint32_t)(v)); CHECK(next(CTL_KCA_HDR) == CTL_ERR); memcpy(b + 8, was_, 4); CHECK(next(n) == (int)n); } while (0)

static void header(void) {
    n = ctl_kca_put_hello(b);
    CHECK(n == 16 && memcmp(b, "KCA1\1\0\0\0\0\0\0\4\0\2\0\0", 16) == 0);
    for (int side = 0; side < 2; side++) {
        from = side ? CTL_KCA_BACKEND : CTL_KCA_DAEMON;
        whole();
        CHECK(f.version == 2);
    }
    for (int i = 0; i < 4; i++) {                /* the magic is looked at from the first octet on */
        b[i] ^= 1;
        CHECK(next((size_t)i) == 0 && next((size_t)i + 1) == CTL_ERR);
        b[i] ^= 1;
    }
    for (int i = -7; i < -4; i++) BAD(i, 1);
    BAD(2, 1); BAD(3, 1);
    BAD_LEN(3); BAD_LEN(5); BAD_LEN(0xffffffff);
    for (int t = 0; t < 256; t++) {              /* the types that there are, each from one side */
        b[4] = (uint8_t)t;
        static const uint8_t LEN[] = { 0, 4, 8 + 64 + 84, 4, 60, 108, 76, 9, 12, 12, 8, 60, 8 };
        ctl_put32(b + 8, t < 13 ? LEN[t] : 4);
        const int a = ctl_kca_next(b, CTL_KCA_HDR, CTL_KCA_BACKEND, false, &f), c = ctl_kca_next(b, CTL_KCA_HDR, CTL_KCA_DAEMON, false, &f);
        const bool one = (t >= CTL_KCA_SUB && t <= CTL_KCA_NEED) || t == CTL_KCA_DONE, two = t >= CTL_KCA_BEGIN && t <= CTL_KCA_LINK && !one;
        CHECK(a == (one ? 0 : CTL_ERR) && c == (two ? 0 : CTL_ERR));
    }
}

static void subs(void) {
    ctl_kca_up_t up[CTL_KCA_UPSTREAMS + 1] = { { "ns1", { .family = 4, .port = 954, .addr = { 192, 0, 2, 1 } } }, { "ns2", { .family = 6, .port = 65535, .addr = { 0x20, 1, 0xd, 0xb8, [15] = 1 } } } }, u;
    up[2] = up[3] = up[4] = up[1];
    from = CTL_KCA_BACKEND;
    n = ctl_kca_put_sub(b, 0xfedcba98, "customers", up, 2);
    CHECK(n == 12 + 8 + 64 + 2 * 84);
    whole();
    CHECK(f.type == CTL_KCA_SUB && f.sub == 0xfedcba98 && f.nup == 2 && strcmp(f.feed, "customers") == 0);
    for (unsigned i = 0; i < 2; i++) {
        ctl_kca_up(&f, i, &u);
        CHECK(strcmp(u.name, up[i].name) == 0 && ctl_addr_eq(&u.addr, &up[i].addr) && u.addr.family == up[i].addr.family);
    }
    BAD(4, 0); BAD(4, 1); BAD(4, 3); BAD(5, 1); BAD(7, 1); BAD(8, 0); BAD(8, ' '); BAD(71, 1);
    BAD(72, 0); BAD(72, '\n'); BAD(135, 1); BAD(136, 0); BAD(136, 5); BAD(137, 1); BAD(140 + 4, 1); BAD(140 + 15, 1);      /* the first upstream: an IPv4 address has 4 octets */
    BAD(136 + 84, 4);                            /* (the second one has 16) */
    BAD_LEN(8 + 64); BAD_LEN(8 + 64 + 4 * 84 + 1);
    n = ctl_kca_put_sub(b, 1, "x", up, CTL_KCA_UPSTREAMS);
    CHECK(n == CTL_KCA_SUB_MAX);
    whole();
    BAD(3, 0);                                   /* (the number 0) */
    CHECK(ctl_kca_put_sub(b, 1, "x", up, 0) == 0 && ctl_kca_put_sub(b, 1, "x", up, CTL_KCA_UPSTREAMS + 1) == 0 && ctl_kca_put_sub(b, 0, "x", up, 1) == 0 && ctl_kca_put_sub(b, 1, "a b", up, 1) == 0);
    up[0].addr.port = 0;
    CHECK(ctl_kca_put_sub(b, 1, "x", up, 1) == 0);
    up[1].name[0] = '\0';
    CHECK(ctl_kca_put_sub(b, 1, "x", up + 1, 1) == 0);
    n = ctl_kca_put_subs(b, 16);
    whole();
    CHECK(f.type == CTL_KCA_SUBS_ARE && f.sub == 16);
    BAD(3, 17); BAD(0, 1);
}

/* the name at `at`: only for a zone, and a good one */
#define NAME_BAD(at) do { BAD(at, 6); BAD(at, 8); BAD(at, 64); BAD((at) + 1, 'E'); BAD((at) + ZLEN - 1, 1); } while (0)

static void backend(void) {
    from = CTL_KCA_BACKEND;
    n = ctl_kca_put_need(b, 0x01020304, 3, CTL_KCA_ZONE, g_id, g_has, ZONE, ZLEN);
    CHECK(n == 12 + 108 + ZLEN);
    whole();
    CHECK(f.type == CTL_KCA_NEED && f.need == 0x01020304 && f.sub == 3 && f.object == CTL_KCA_ZONE && memcmp(f.id, g_id, 48) == 0 && memcmp(f.has, g_has, 48) == 0 && f.zone_len == ZLEN && memcmp(f.zone, ZONE, ZLEN) == 0);
    BAD(7, 0); BAD(8, 0); BAD(8, CTL_KCA_ROOT); BAD(8, CTL_KCA_BUCKET); BAD(8, 4); BAD(9, 1); BAD(11, 1); NAME_BAD(108);
    BAD_LEN(107); BAD_LEN(108 + 256);
    n = ctl_kca_put_need(b, 1, 1, CTL_KCA_BUCKET, g_id, NULL, NULL, 0);
    CHECK(n == 12 + 108);
    whole();
    CHECK(f.object == CTL_KCA_BUCKET && !f.zone && f.zone_len == 0 && ctl_is_zero(f.has, 48));
    BAD(3, 0); BAD(8, CTL_KCA_ZONE); BAD(8, CTL_KCA_ROOT);
    n = ctl_kca_put_need(b, 1, 1, CTL_KCA_ZONE, g_id, NULL, (const uint8_t *)"", 1);      /* the root zone */
    whole();
    CHECK(f.zone_len == 1);
    for (uint8_t r = CTL_KCA_TAKEN; r <= CTL_KCA_MISFIT; r++) {
        n = ctl_kca_put_done(b, 0x0102030405060708ULL, r);
        whole();
        CHECK(f.type == CTL_KCA_DONE && f.token == 0x0102030405060708ULL && f.state == r);
    }
    BAD(8, 5); BAD(9, 1); BAD(11, 1); BAD_LEN(11); BAD_LEN(13);
    n = ctl_kca_put_state(b, 2, g_id, 0x01020304);
    whole();
    CHECK(f.type == CTL_KCA_STATE && f.sub == 2 && f.age == 0x01020304 && memcmp(f.id, g_id, 48) == 0);
    CHECK(f.mark == 0);
    BAD(3, 0); BAD(59, 1); BAD_LEN(59); BAD_LEN(61);
    ctl_kca_put_mark(b, 1ll << 40, 0x1234567);
    whole();
    CHECK(!f.had && f.mark == 0x234567 + 2);                             /* (modulo 0xffffff, and one more) */
    n = ctl_kca_put_state(b, 2, NULL, CTL_AGE_NONE);                     /* no manifest yet */
    whole();
    CHECK(ctl_is_zero(f.id, 48) && f.age == CTL_AGE_NONE && !f.had);
    n = ctl_kca_put_had(b, 2, g_id, 7);                                  /* none, and the one of before the start */
    whole();
    CHECK(f.type == CTL_KCA_STATE && f.had && f.sub == 2 && f.age == 7 && memcmp(f.id, g_id, CTL_KCA_HAD) == 0 && ctl_is_zero(f.id + CTL_KCA_HAD, 48 - CTL_KCA_HAD));
    BAD(16, 1); BAD(55, 1); BAD(59, 2);
    ctl_kca_put_mark(b, 100, 5);
    whole();
    CHECK(f.had && f.mark == 6 && f.age == 7);
    const uint8_t no[CTL_KCA_HAD] = { 0 };
    n = ctl_kca_put_had(b, 2, no, 7);
    CHECK(ctl_kca_next(b, n, from, false, &f) == CTL_ERR);
}

static void fetcher(void) {
    char text[300];
    from = CTL_KCA_DAEMON;
    n = ctl_kca_put_begin(b, 9, 3, 0x01020304, CTL_KCA_ZONE, &(ctl_kca_zone_t){ CTL_KCA_KRD1, true, 0x01020304 }, g_id, ZONE, ZLEN);
    CHECK(n == 12 + 76 + ZLEN);
    whole();
    CHECK(f.type == CTL_KCA_BEGIN && f.token == 9 && f.sub == 3 && f.need == 0x01020304 && f.object == CTL_KCA_ZONE && f.kind == CTL_KCA_KRD1 && f.listed && f.age == 0x01020304 && memcmp(f.id, g_id, 48) == 0 && f.zone_len == ZLEN && memcmp(f.zone, ZONE, ZLEN) == 0);
    BAD(11, 0); BAD(16, 0); BAD(16, 6); BAD(16, CTL_KCA_ROOT); BAD(16, CTL_KCA_BUCKET); BAD(16, CTL_KCA_CHANGES); BAD(17, 2); BAD(18, 2); BAD(19, 1); NAME_BAD(76);
    BAD_LEN(75); BAD_LEN(76 + 256);
    n = ctl_kca_put_begin(b, 9, 3, 7, CTL_KCA_BUCKET, NULL, g_id, NULL, 0);
    whole();
    CHECK(f.object == CTL_KCA_BUCKET && f.need == 7 && !f.zone);
    BAD(15, 0); BAD(16, CTL_KCA_ZONE); BAD(16, CTL_KCA_ROOT); BAD(16, CTL_KCA_TIMES); BAD(17, 1); BAD(18, 1); BAD(68, 1); BAD(72, 1); BAD(75, 1);
    n = ctl_kca_put_begin(b, 9, 3, 7, CTL_KCA_ZONE, &(ctl_kca_zone_t){ CTL_KCA_WHOLE, false, CTL_AGE_NONE }, g_id, ZONE, ZLEN);
    CHECK(ctl_kca_next(b, n, from, false, &f) == CTL_ERR);               /* (a zone without an age would never expire) */
    static const uint8_t UNASKED[] = { CTL_KCA_ROOT, CTL_KCA_CHANGES, CTL_KCA_TIMES };
    for (unsigned i = 0; i < 3; i++) {
        n = ctl_kca_put_begin(b, 9, 3, 0, UNASKED[i], NULL, g_id, NULL, 0);
        whole();
        CHECK(f.object == UNASKED[i] && f.need == 0 && !f.zone);
        BAD(15, 1); BAD(16, CTL_KCA_BUCKET); BAD(16, CTL_KCA_ZONE); BAD(17, 1); BAD(18, 1);
        n = ctl_kca_put_begin(b, 9, 3, 0, UNASKED[i], &(ctl_kca_zone_t){ .age = 77 }, g_id, NULL, 0);         /* how old a manifest is; a list has no age */
        if (UNASKED[i] == CTL_KCA_TIMES) CHECK(ctl_kca_next(b, n, from, false, &f) == CTL_ERR);
        else CHECK(ctl_kca_next(b, n, from, false, &f) == (int)n && f.age == 77);
    }
    n = ctl_kca_put_data(b, 5, CTL_KCA_DATA_MAX);
    CHECK(n == CTL_KCA_MAX);
    whole();
    CHECK(f.type == CTL_KCA_DATA && f.token == 5 && f.len == CTL_KCA_DATA_MAX && f.data == b + 20);
    BAD_LEN(8); BAD_LEN(8 + CTL_KCA_DATA_MAX + 1);
    for (uint8_t s = CTL_KCA_OK; s <= CTL_KCA_BROKEN; s++) {
        n = ctl_kca_put_end(b, 5, s);
        whole();
        CHECK(f.type == CTL_KCA_END && f.token == 5 && f.state == s);
    }
    BAD(8, 2); BAD(9, 1); BAD(11, 1); BAD_LEN(8);
    n = ctl_kca_put_not_there(b, 0x01020304, 3);
    CHECK(n == 12 + 8);
    whole();
    CHECK(f.type == CTL_KCA_NOT_THERE && f.need == 0x01020304 && f.sub == 3);
    BAD(7, 0); BAD_LEN(7); BAD_LEN(9);
    n = ctl_kca_put_not_there(b, 1, 3);
    whole();
    BAD(3, 0);
    n = ctl_kca_put_fresh(b, 4, g_id, 60);
    whole();
    CHECK(f.type == CTL_KCA_FRESH && f.sub == 4 && f.age == 60 && memcmp(f.id, g_id, 48) == 0);
    BAD(3, 0); BAD_LEN(59);
    ctl_kca_put_mark(b, 1000000, 123456);
    whole();
    CHECK(f.age == 60 && f.mark == 123457);
    n = ctl_kca_put_fresh(b, 4, g_id, CTL_AGE_NONE);                     /* what nobody has confirmed is not fresh */
    CHECK(ctl_kca_next(b, n, from, false, &f) == CTL_ERR);
    n = ctl_kca_put_link(b, 4, 3, 0, "no answer for 60 s\n\x1b[31m\xff");
    whole();
    CHECK(f.type == CTL_KCA_LINK && f.sub == 4 && f.up == 3 && f.state == 0 && f.len == 25 && memcmp(f.data, "no answer for 60 s??[31m?", 25) == 0);
    BAD(3, 0); BAD(4, 4); BAD(5, 2); BAD(6, 1); BAD(7, 1); BAD(8, '\n'); BAD(8, 0x7f); BAD(32, 0); BAD_LEN(7); BAD_LEN(8 + 201);
    memset(text, 'x', sizeof(text) - 1);
    text[sizeof(text) - 1] = '\0';
    n = ctl_kca_put_link(b, 4, 0, 1, text);
    whole();
    CHECK(f.len == CTL_KCA_TEXT_MAX && f.state == 1);
    n = ctl_kca_put_link(b, 4, 0, 1, "");
    whole();
    CHECK(f.len == 0);
}

int main(void) {
    printf("test_ctl_kca\n");
    t_fill(g_id, sizeof(g_id));
    t_fill(g_has, sizeof(g_has));
    RUN(header);
    RUN(subs);
    RUN(backend);
    RUN(fetcher);
    printf("PASS: test_ctl_kca\n");
    return 0;
}
