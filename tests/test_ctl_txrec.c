/*
 * test_ctl_txrec.c - the records, configuration sets and guards of the egress helper (src/ctl/ctl_txrec.c), against docs/kdctl1-spec.md 14.2 and 14.3.
 * Needs no crypto library.
 */
#include "ctl_test.h"
#include "ctl_txrec.h"

static ctl_addr_t v4(int a, int b, int c, int d, int port) { return (ctl_addr_t){ .family = 4, .addr = { (uint8_t)a, (uint8_t)b, (uint8_t)c, (uint8_t)d }, .port = (uint16_t)port }; }
static ctl_addr_t v6(int a, int b, int last, int port) {
    ctl_addr_t x = { .family = 6, .addr = { (uint8_t)a, (uint8_t)b }, .port = (uint16_t)port };
    x.addr[15] = (uint8_t)last;
    return x;
}

/* gives the reader in, at most `step` octets at a time; the results that are not 0 are counted in *whole, -1 for an error */
static int feed(ctl_txrec_rd_t *rd, const uint8_t *in, size_t len, size_t step, int *whole) {
    size_t at = 0;
    *whole = 0;
    while (at < len) {
        size_t n;
        uint8_t *p = ctl_txrec_room(rd, &n);
        CHECK(n > 0 && p >= rd->b && p + n <= rd->b + sizeof(rd->b));
        if (n > step) n = step;
        if (n > len - at) n = len - at;
        memcpy(p, in + at, n);
        at += n;
        const int r = ctl_txrec_took(rd, n);
        if (r < 0) return -1;
        *whole += r;
    }
    return 0;
}

static void records(void) {
    static uint8_t out[3 * CTL_TXREC_MAX], pay[CTL_DGRAM_MAX];
    static ctl_txrec_rd_t rd;
    t_fill(pay, sizeof(pay));
    const ctl_txrec_t a = { .kind = CTL_TX_SEND, .sock = 7, .to = v4(192, 0, 2, 9, 40000), .len = 1200 }, f = { .kind = CTL_TX_FLUSH },
                      b = { .kind = CTL_TX_SEND, .sock = 0, .to = v6(0x20, 0x01, 5, 1), .len = 33 };
    size_t n = ctl_txrec_put(out, &a, pay);
    CHECK(n == 1224 && out[0] == 0 && out[1] == 7 && out[2] == 4 && out[3] == 0 && out[4] == 40000 >> 8 && out[5] == (40000 & 255) && out[6] == 1200 >> 8 && out[7] == (1200 & 255));
    CHECK(memcmp(out + 8, "\xc0\x00\x02\x09\0\0\0\0\0\0\0\0\0\0\0\0", 16) == 0 && memcmp(out + 24, pay, 1200) == 0);
    n += ctl_txrec_put(out + n, &f, NULL);
    CHECK(n == 1224 + 24);
    n += ctl_txrec_put(out + n, &b, pay);
    CHECK(n == 1224 + 24 + 57);
    for (size_t step = 1; step < 1300; step = step < 60 ? step + 1 : step * 2) {
        int whole;
        memset(&rd, 0, sizeof(rd));
        CHECK(feed(&rd, out, n, step, &whole) == 0 && whole == 3);
        CHECK(rd.rec.kind == CTL_TX_SEND && rd.rec.len == 33 && ctl_addr_eq(&rd.rec.to, &b.to) && memcmp(rd.b + CTL_TXREC_HDR, pay, 33) == 0);
        CHECK(feed(&rd, out, 1224 + 23, step, &whole) == 0 && whole == 1);       /* the FLUSH is one octet short */
    }
}

static int one(const uint8_t h[CTL_TXREC_HDR]) {
    ctl_txrec_t r;
    return ctl_txrec_get(h, &r);
}

static void record_errors(void) {
    uint8_t h[CTL_TXREC_MAX], pay[CTL_DGRAM_MAX] = { 2, 1 };
    ctl_txrec_t r = { .kind = CTL_TX_SEND, .sock = 1, .to = v4(192, 0, 2, 9, 40000), .len = 33 };
    ctl_txrec_put(h, &r, pay);
    CHECK(one(h) == CTL_OK);
#define BAD(i, v) do { const uint8_t was = h[i]; h[i] = (v); CHECK(one(h) == CTL_ERR); h[i] = was; CHECK(one(h) == CTL_OK); } while (0)
    BAD(0, 2);
    BAD(0, 1);                                   /* a FLUSH with an address */
    BAD(1, 8);
    BAD(2, 0);
    BAD(2, 5);
    BAD(3, 1);
    BAD(7, 32);
    BAD(12, 1);                                  /* IPv4 with a 5th octet */
    BAD(23, 1);
#undef BAD
    h[1] = 7;
    CHECK(one(h) == CTL_OK);
    ctl_put16(h + 6, 1200);
    CHECK(one(h) == CTL_OK);
    ctl_put16(h + 6, 1201);
    CHECK(one(h) == CTL_ERR);
    r.kind = CTL_TX_FLUSH;
    r.sock = 0;
    r.to = (ctl_addr_t){ .family = 0 };
    r.len = 0;
    ctl_txrec_put(h, &r, NULL);
    for (int i = 1; i < CTL_TXREC_HDR; i++) {
        h[i] = 1;
        CHECK(one(h) == CTL_ERR);
        h[i] = 0;
    }
    /* the reader stops at the header: nothing after it is waited for */
    static ctl_txrec_rd_t rd;
    int whole;
    h[0] = 9;
    CHECK(feed(&rd, h, CTL_TXREC_HDR, 7, &whole) == -1 && whole == 0);
}

static void set_fill(ctl_set_t *s, unsigned n) {
    memset(s, 0, sizeof(*s));
    s->ceiling = 0x11;
    s->rate = 100000000;
    s->dgrams = ctl_set_dgrams(s->rate);
    s->allow_set = true;
    s->nallow = (uint16_t)n;
    for (unsigned i = 0; i < n; i++) {
        s->allow[i].family = i & 1 ? 6 : 4;
        s->allow[i].prefix = (uint8_t)(i & 1 ? 64 : 24);
        t_fill(s->allow[i].addr, i & 1 ? 16 : 4);
    }
}

static int set_feed(ctl_set_rd_t *rd, const uint8_t *in, size_t len, size_t step, ctl_set_t *s) {
    size_t at = 0;
    int got = 0;
    while (at < len) {
        size_t n;
        uint8_t *p = ctl_set_room(rd, &n);
        CHECK(n > 0 && p >= rd->b && p + n <= rd->b + sizeof(rd->b));
        if (n > step) n = step;
        if (n > len - at) n = len - at;
        memcpy(p, in + at, n);
        at += n;
        const int r = ctl_set_took(rd, n, s);
        if (r < 0) return -1;
        got += r;
    }
    return got;
}

static void sets(void) {
    static uint8_t out[2 * CTL_SET_MAX];
    static ctl_set_t s, t;
    static ctl_set_rd_t rd;
    CHECK(CTL_SET_MAX == 2334);
    CHECK(ctl_set_dgrams(100000000) == 20000 && ctl_set_dgrams(128000000) == 20000 && ctl_set_dgrams(1000000000) == 156250 && ctl_set_dgrams(CTL_RATE_MAX) == 1562500);
    for (unsigned n = 0; n <= CTL_ALLOW_MAX; n += n < 3 ? 1 : 25) {
        for (size_t step = 1; step < 3000; step = step < 40 ? step + 1 : step * 2) {
            set_fill(&s, n);
            const size_t len = ctl_set_put(out, &s);
            CHECK(len == 30 + 18 * (size_t)n);
            memset(&t, 0xff, sizeof(t));
            CHECK(set_feed(&rd, out, len, step, &t) == 1 && memcmp(&s, &t, sizeof(s)) == 0);
            const size_t two = len + ctl_set_put(out + len, &s);         /* two sets in one read are two sets */
            CHECK(set_feed(&rd, out, two, step, &t) == 2 && rd.have == 0);
        }
    }
    set_fill(&s, CTL_ALLOW_MAX);
    CHECK(ctl_set_put(out, &s) == CTL_SET_MAX);
    s.allow_set = false;                         /* "not configured" is not "nobody" */
    s.nallow = 0;
    const size_t len = ctl_set_put(out, &s);
    const ctl_addr_t a = v4(203, 0, 113, 5, 1);
    CHECK(set_feed(&rd, out, len, 99, &t) == 1 && !t.allow_set && ctl_set_allowed(&t, &a));
    s.allow_set = true;
    ctl_set_put(out, &s);
    CHECK(set_feed(&rd, out, len, 99, &t) == 1 && t.allow_set && !ctl_set_allowed(&t, &a));
}

static void set_errors(void) {
    static uint8_t out[CTL_SET_MAX];
    static ctl_set_t s, t, before;
    set_fill(&s, 2);
    const size_t len = ctl_set_put(out, &s);
    memset(&t, 0x5a, sizeof(t));
    before = t;
#define BAD(i, v) do { static ctl_set_rd_t rd; memset(&rd, 0, sizeof(rd)); const uint8_t was = out[i]; out[i] = (v); CHECK(set_feed(&rd, out, len, 5, &t) == -1); out[i] = was; \
                       CHECK(memcmp(&t, &before, sizeof(t)) == 0); } while (0)
    BAD(0, 'X');
    BAD(4, CTL_LINK_VERSION + 1);                /* the version */
    BAD(5, 2);                                   /* a flag without a meaning */
    BAD(5, 0);                                   /* prefixes, and "not configured" */
    BAD(7, 1);
    BAD(11, 17);
    BAD(11, 55);
    BAD(9, 1);                                   /* longer than any set */
    BAD(29, 1);                                  /* the number of prefixes and the length */
    BAD(29, 3);
    BAD(30, 5);                                  /* a family */
    BAD(31, 33);
    BAD(36, 1);                                  /* IPv4 with a 5th octet */
    BAD(49, 129);
#undef BAD
    for (int i = 0; i < 3; i++) {
        static ctl_set_rd_t rd;
        ctl_set_t x = s;
        if (i == 0) x.rate = CTL_RATE_MIN - 1;
        if (i == 1) x.rate = CTL_RATE_MAX + 1;
        if (i == 2) x.dgrams = 0;
        memset(&rd, 0, sizeof(rd));
        ctl_set_put(out, &x);
        CHECK(set_feed(&rd, out, len, 100, &t) == -1);
    }
}

static void allow_from(void) {
    ctl_set_t s = { .allow_set = true, .nallow = 4, .allow = { { 4, 24, { 198, 51, 100 } }, { 4, 32, { 192, 0, 2, 7 } }, { 6, 33, { 0x20, 0x01, 0x0d, 0xb8, 0x80 } }, { 4, 12, { 172, 16 } } } };
    const struct { ctl_addr_t a; bool ok; } c[] = {
        { v4(198, 51, 100, 0, 1), true }, { v4(198, 51, 100, 255, 1), true }, { v4(198, 51, 101, 0, 1), false }, { v4(192, 0, 2, 7, 1), true }, { v4(192, 0, 2, 6, 1), false },
        { v4(172, 31, 255, 255, 1), true }, { v4(172, 32, 0, 0, 1), false }, { v4(172, 15, 0, 0, 1), false }, { v6(0x20, 0x01, 1, 1), false },
    };
    for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) CHECK(ctl_set_allowed(&s, &c[i].a) == c[i].ok);
    ctl_addr_t x = { .family = 6, .addr = { 0x20, 0x01, 0x0d, 0xb8, 0xff } };
    CHECK(ctl_set_allowed(&s, &x));
    x.addr[4] = 0x7f;
    CHECK(!ctl_set_allowed(&s, &x));
    s.allow[0].prefix = 0;
    CHECK(ctl_set_allowed(&s, &c[2].a) && !ctl_set_allowed(&s, &x));     /* 0.0.0.0/0 is not ::/0 */
}

static void guards(void) {
    static ctl_set_t s;
    ctl_txguard_t g;
    uint8_t p[CTL_DGRAM_MAX] = { CTL_DATA, 1 };
    s.rate = 100000000;
    s.dgrams = ctl_set_dgrams(s.rate);
    const uint64_t t0 = 77 * CTL_SEC;
    ctl_txrec_t r = { .kind = CTL_TX_SEND, .to = v4(192, 0, 2, 1, 1), .len = 1200 };
#define G(mono) ctl_txguard(&g, &s, 4, &r, p, (mono))
    ctl_txguard_init(&g, &s, t0);
    for (int type = 0; type < 256; type++) {
        p[0] = (uint8_t)type;
        CHECK(G(t0) == (type == 2 || type == 3 || type == 5 ? CTL_TXG_SEND : CTL_TXG_TYPE));
    }
    p[0] = CTL_DATA;
    p[1] = 2;
    CHECK(G(t0) == CTL_TXG_TYPE);
    p[1] = 1;
    r.to.port = 0;
    CHECK(G(t0) == CTL_TXG_ADDRESS);
    r.to.port = 65535;
    CHECK(G(t0) == CTL_TXG_SEND && ctl_txguard(&g, &s, 6, &r, p, t0) == CTL_TXG_ADDRESS);
    static const struct { uint8_t a; bool ok; } first[] = { { 0, false }, { 1, true }, { 127, true }, { 223, true }, { 224, false }, { 239, false }, { 240, false }, { 255, false } };
    for (size_t i = 0; i < sizeof(first) / sizeof(first[0]); i++) {
        r.to.addr[0] = first[i].a;
        CHECK((G(t0) == CTL_TXG_SEND) == first[i].ok);
    }
    const struct { ctl_addr_t a; bool ok; } six[] = {
        { v6(0, 0, 0, 1), false }, { v6(0, 0, 1, 1), true }, { v6(0xff, 2, 1, 1), false }, { v6(0xfe, 0x80, 1, 1), false }, { v6(0xfe, 0xbf, 1, 1), false }, { v6(0xfe, 0xc0, 1, 1), true },
        { v6(0xfd, 0, 1, 1), true }, { { .family = 6, .addr = { [10] = 0xff, [11] = 0xff, [12] = 192 }, .port = 1 }, false }, { { .family = 5, .addr = { 1 }, .port = 1 }, false },
    };
    for (size_t i = 0; i < sizeof(six) / sizeof(six[0]); i++) {
        r.to = six[i].a;
        CHECK((ctl_txguard(&g, &s, 6, &r, p, t0) == CTL_TXG_SEND) == six[i].ok);
    }
    r.to = v4(192, 0, 2, 1, 1);
    s.allow_set = true;
    CHECK(G(t0) == CTL_TXG_ALLOW);
    s.allow_set = false;
    /* answers to handshakes: 160 at once, then 160 a second; other datagrams do not use them up */
    ctl_txguard_init(&g, &s, t0);
    p[0] = CTL_EN2;
    for (int i = 0; i < 160; i++) CHECK(G(t0) == CTL_TXG_SEND);
    CHECK(G(t0) == CTL_TXG_HS_RATE && G(t0 + 6249) == CTL_TXG_HS_RATE && G(t0 + 6250) == CTL_TXG_SEND && G(t0 + 6250) == CTL_TXG_HS_RATE);
    p[0] = CTL_HS2;
    CHECK(G(t0 + 6250) == CTL_TXG_HS_RATE && G(t0) == CTL_TXG_HS_RATE);          /* a clock that goes back is no time */
    p[0] = CTL_DATA;
    CHECK(G(t0 + 6250) == CTL_TXG_SEND);
    /* datagrams: 20,000 at once, the next one 50 us later */
    ctl_txguard_init(&g, &s, t0);
    r.len = 33;
    for (int i = 0; i < 20000; i++) CHECK(G(t0) == CTL_TXG_SEND);
    CHECK(G(t0) == CTL_TXG_RATE && G(t0 + 49) == CTL_TXG_RATE && G(t0 + 50) == CTL_TXG_SEND && G(t0 + 50) == CTL_TXG_RATE);
    /* octets: 13,750,000 a second at 100 Mbit/s */
    ctl_txguard_init(&g, &s, t0);
    r.len = 1200;
    int n = 0;
    while (G(t0) == CTL_TXG_SEND) n++;
    CHECK(n == 13750000 / 1200);
    n = 0;
    for (uint64_t us = 1; us <= CTL_SEC; us++) n += G(t0 + us) == CTL_TXG_SEND;
    CHECK(n >= 13750000 / 1200 - 1 && n <= 13750000 / 1200 + 1);
    s.rate = CTL_RATE_MIN;                       /* small rates have a burst of 1 MiB */
    ctl_txguard_init(&g, &s, t0);
    for (n = 0; G(t0) == CTL_TXG_SEND;) n++;
    CHECK(n == 1048576 / 1200);
#undef G
}

static void upstream_messages(void) {
    ctl_upmsg_t m = { .to = { .family = 4, .port = 954, .addr = { 192, 0, 2, 1 } } }, r;
    uint8_t b[CTL_UPMSG_LEN];
    ctl_upmsg_put(b, &m);
    CHECK(memcmp(b, "KCU1\1\4\3\272\300\0\2\1\0\0\0\0\0\0\0\0\0\0\0\0", CTL_UPMSG_LEN) == 0);
    CHECK(ctl_upmsg_get(b, sizeof(b), &r) == CTL_OK && !r.gone && ctl_addr_eq(&r.to, &m.to));
    for (size_t n = 0; n < sizeof(b); n++) CHECK(ctl_upmsg_get(b, n, &r) == CTL_ERR);
#define BAD(i, v) do { const uint8_t was = b[i]; b[i] = (v); CHECK(ctl_upmsg_get(b, sizeof(b), &r) == CTL_ERR); b[i] = was; } while (0)
    BAD(3, '2'); BAD(4, 2); BAD(5, 0); BAD(5, 5); BAD(12, 1); BAD(23, 1);
#undef BAD
    b[6] = b[7] = 0;                             /* no port */
    CHECK(ctl_upmsg_get(b, sizeof(b), &r) == CTL_ERR);
    m = (ctl_upmsg_t){ .gone = true, .to = { .family = 6, .port = 1, .addr = { 0x20, 1, [15] = 1 } } };
    ctl_upmsg_put(b, &m);
    CHECK(ctl_upmsg_get(b, sizeof(b), &r) == CTL_OK && r.gone && ctl_addr_eq(&r.to, &m.to) && r.to.family == 6);
}

int main(void) {
    printf("Running tests of the records of the egress helper...\n");
    RUN(records);
    RUN(record_errors);
    RUN(sets);
    RUN(set_errors);
    RUN(allow_from);
    RUN(guards);
    RUN(upstream_messages);
    printf("[PASS] ctl_txrec\n");
    return 0;
}
