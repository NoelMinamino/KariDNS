/*
 * test_ctl_wire.c - src/ctl/ctl_wire.c against docs/kdctl1-spec.md 5, 11.1, 12.2 and 13.2: every offset is written out here again from the
 * tables of the document, every length around a limit is tried, and every parser gets random and cut input (in a buffer of the exact size, so
 * that ASan sees one byte too many).
 */
#include "ctl_test.h"
#include "ctl_wire.h"

static const uint8_t *exact(const uint8_t *p, size_t n) {      /* a copy that ends where the data ends; the last one is freed */
    static uint8_t *b;
    free(b);
    b = malloc(n ? n : 1);
    CHECK(b);
    if (n) memcpy(b, p, n);
    return b;
}

static void integers_addresses_names(void) {
    uint8_t b[8];
    ctl_put64(b, 0x0102030405060708ULL);
    for (int i = 0; i < 8; i++) CHECK(b[i] == i + 1);
    CHECK(ctl_get64(b) == 0x0102030405060708ULL && ctl_get32(b) == 0x01020304 && ctl_get16(b + 6) == 0x0708);
    CHECK(ctl_is_zero(b, 0) && !ctl_is_zero(b, 1));

    ctl_addr_t a = { .family = 6, .port = 953 }, x = a;
    a.addr[0] = x.addr[0] = 0x20;
    CHECK(ctl_addr_eq(&a, &x) && ctl_addr_same_source(&a, &x));
    x.port = 954;
    CHECK(!ctl_addr_eq(&a, &x) && ctl_addr_same_source(&a, &x));
    x.addr[8] = 1;                               /* the same /64 */
    CHECK(ctl_addr_same_source(&a, &x));
    x.addr[7] = 1;
    CHECK(!ctl_addr_same_source(&a, &x));
    a.family = x.family = 4;
    CHECK(ctl_addr_same_source(&a, &x));         /* bytes 0 to 3 */
    x.addr[3] = 1;
    CHECK(!ctl_addr_same_source(&a, &x));
    x = a;
    x.family = 6;
    CHECK(!ctl_addr_eq(&a, &x) && !ctl_addr_same_source(&a, &x));

    char n[CTL_NAME_LEN + 2], back[CTL_NAME_LEN];
    uint8_t f[CTL_NAME_LEN];
    memset(n, 'a', sizeof(n));
    n[63] = '\0';
    CHECK(ctl_name_ok(n) && ctl_name_put(f, n) == CTL_OK && f[63] == 0 && ctl_name_get(f, back) == CTL_OK && strcmp(n, back) == 0);
    n[63] = 'a';
    n[64] = '\0';
    CHECK(!ctl_name_ok(n) && ctl_name_put(f, n) != CTL_OK && !ctl_name_ok(""));
    CHECK(ctl_name_ok("Az09._-") && !ctl_name_ok("a b") && !ctl_name_ok("a/b") && !ctl_name_ok("a\n") && !ctl_name_ok("\xc3\xa4"));
    CHECK(ctl_name_put(f, "ns1") == CTL_OK);
    f[10] = 'x';                                 /* bytes after the end of the name */
    CHECK(ctl_name_get(f, back) != CTL_OK);
    memset(f, 'x', sizeof(f));
    CHECK(ctl_name_get(f, back) != CTL_OK);
    memset(f, 0, sizeof(f));
    CHECK(ctl_name_get(f, back) != CTL_OK);
}

static void handshake_datagrams(void) {
    static const struct { uint8_t type; unsigned frags; size_t body, last; } T[] = {      /* the table of 5.1 */
        { 1, 6, 6816, 1200 }, { 2, 6, 6340, 724 }, { 4, 8, 9088, 1200 }, { 5, 8, 9012, 1124 },
    };
    static uint8_t body[CTL_BODY_MAX], back[CTL_BODY_MAX];
    uint8_t loc[16], id[16], d[CTL_DGRAM_MAX + 1];
    t_fill(body, sizeof(body));
    t_fill(loc, 16);
    t_fill(id, 16);
    CHECK(ctl_body_len(3) == 0 && ctl_frag_count(3) == 0 && ctl_body_len(0) == 0 && ctl_body_len(6) == 0 && ctl_frag_count(200) == 0 && ctl_frag_dgram_len(3, 0) == 0);
    for (size_t t = 0; t < 4; t++) {
        const uint8_t type = T[t].type;
        CHECK(ctl_body_len(type) == T[t].body && ctl_frag_count(type) == T[t].frags && ctl_frag_dgram_len(type, T[t].frags - 1) == T[t].last && ctl_frag_dgram_len(type, T[t].frags) == 0);
        for (unsigned i = 0; i < T[t].frags; i++) {
            const size_t len = i + 1 == T[t].frags ? T[t].last : 1200;
            memset(d, 0xee, sizeof(d));
            CHECK(ctl_frag_put(d, type, i, 0x0102030405060708ULL, loc, id, body) == len - 16);
            CHECK(d[0] == type && d[1] == 1 && d[2] == 1 && d[3] == i && d[4] == T[t].frags && d[5] == 0 && d[6] << 8 == (int)(T[t].body & 0xff00) && d[7] == (T[t].body & 0xff));
            CHECK(d[8] == 1 && d[15] == 8 && memcmp(d + 16, loc, 16) == 0 && memcmp(d + 32, id, 16) == 0 && memcmp(d + 48, body + 1136 * i, len - 64) == 0);
            ctl_frag_t f;
            CHECK(ctl_frag_parse(exact(d, len), len, &f) == CTL_OK && f.type == type && f.index == i && f.count == T[t].frags && f.msg_len == T[t].body);
            CHECK(f.timestamp == 0x0102030405060708ULL && f.data_len == len - 64 && f.signed_len == len - 16 && memcmp(f.locator, loc, 16) == 0 && memcmp(f.hs_id, id, 16) == 0);
            memcpy(back + 1136 * i, f.data, f.data_len);
            CHECK(f.tag == f.data + f.data_len);
            CHECK(ctl_frag_parse(d, len - 1, &f) != CTL_OK && ctl_frag_parse(d, len + 1, &f) != CTL_OK);
            for (int k = 0; k < 8; k++) {        /* every byte of the constant part */
                const uint8_t was = d[k];
                d[k] ^= 0x40;
                CHECK(ctl_frag_parse(d, len, &f) != CTL_OK);
                d[k] = was;
            }
        }
        CHECK(memcmp(back, body, T[t].body) == 0);
        uint8_t h[CTL_HDR_LEN];                  /* 6.1 */
        ctl_hdr(h, type, 0x1112131415161718ULL, loc, id);
        CHECK(sizeof(h) == 46 && h[0] == type && h[1] == 1 && h[2] == 1 && h[3] == T[t].frags && ctl_get16(h + 4) == T[t].body && h[6] == 0x11 && h[13] == 0x18
              && memcmp(h + 14, loc, 16) == 0 && memcmp(h + 30, id, 16) == 0);
    }
    ctl_frag_t f;
    for (size_t n = 0; n < 64; n++) CHECK(ctl_frag_parse(exact(d, n), n, &f) != CTL_OK);
}

static void params(void) {
    ctl_params_t p, q;
    uint8_t b[32];
    ctl_params_default(&p, true, 0xa1b2c3d4);
    CHECK(p.max_rpc == 64 && p.max_rpc_stream == 64 && p.max_bulk == 8 && p.max_bulk_stream == 4 && p.max_rpc_streams == 16 && p.max_bulk_streams == 2);
    ctl_params_put(b, &p);
    static const uint8_t WANT[32] = { 0xa1, 0xb2, 0xc3, 0xd4, 0, 0, 0, 64, 0, 0, 0, 64, 0, 0, 0, 8, 0, 0, 0, 4, 0, 16, 0, 2, 1 };
    CHECK(memcmp(b, WANT, 32) == 0 && ctl_params_get(b, true, &q) == CTL_OK && memcmp(&p, &q, sizeof(p)) == 0);
    CHECK(ctl_params_get(b, false, &q) != CTL_OK);         /* 64 KiB are not enough at the initiator */
    ctl_params_default(&p, false, 1);
    CHECK(p.max_rpc == 1024 && p.max_rpc_stream == 1024 && p.max_rpc_streams == 0 && p.max_bulk_streams == 0);
    ctl_params_put(b, &p);
    CHECK(ctl_params_get(b, false, &q) == CTL_OK && ctl_params_get(b, true, &q) != CTL_OK);      /* max_rpc_streams 0 from a responder */
    for (int k = 24; k < 32; k++) {              /* frame_version and the reserved bytes */
        b[k] ^= 2;
        CHECK(ctl_params_get(b, false, &q) != CTL_OK);
        b[k] ^= 2;
    }
    memset(b, 0, 4);
    CHECK(ctl_params_get(b, false, &q) != CTL_OK);
    ctl_params_default(&p, true, 1);
    p.max_rpc_stream = 65;
    ctl_params_put(b, &p);
    CHECK(ctl_params_get(b, true, &q) != CTL_OK);
    p.max_rpc_stream = 63;
    ctl_params_put(b, &p);
    CHECK(ctl_params_get(b, true, &q) != CTL_OK);
    p.max_rpc_stream = 64;
    p.max_bulk_stream = 9;
    ctl_params_put(b, &p);
    CHECK(ctl_params_get(b, true, &q) != CTL_OK);
}

static void data_header(void) {
    uint8_t d[CTL_DGRAM_RX_MAX + 1] = { 0 };
    uint32_t ix;
    uint64_t pn;
    ctl_data_hdr_put(d, 0x01020304, 0x0a0b0c0d0e0f1011ULL);
    static const uint8_t WANT[16] = { 3, 1, 0, 0, 1, 2, 3, 4, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11 };
    CHECK(memcmp(d, WANT, 16) == 0);
    CHECK(ctl_data_hdr_get(d, 33, &ix, &pn) == CTL_OK && ix == 0x01020304 && pn == 0x0a0b0c0d0e0f1011ULL);
    CHECK(ctl_data_hdr_get(d, 32, &ix, &pn) != CTL_OK && ctl_data_hdr_get(d, 0, &ix, &pn) != CTL_OK);       /* n >= 1 */
    CHECK(ctl_data_hdr_get(d, 1452, &ix, &pn) == CTL_OK && ctl_data_hdr_get(d, 1453, &ix, &pn) != CTL_OK);
    for (int k = 0; k < 4; k++) {
        d[k] ^= 1;
        CHECK(ctl_data_hdr_get(d, 100, &ix, &pn) != CTL_OK);
        d[k] ^= 1;
    }
}

static int one_frame(const uint8_t *p, size_t n, ctl_frame_t *f) {
    size_t off = 0;
    const int r = ctl_frame_next(exact(p, n), n, &off, f);
    CHECK(r != 1 || off <= n);
    return r;
}

/* every cut of a frame, and its length field off by one, is an error */
static void frame_strict(const uint8_t *p, size_t n, bool fixed) {
    ctl_frame_t f;
    uint8_t b[1500];
    CHECK(one_frame(p, n, &f) == 1);
    for (size_t k = 1; k < n; k++) CHECK(one_frame(p, k, &f) == CTL_ERR);
    if (!fixed) return;
    memcpy(b, p, n);
    b[n] = 0;
    ctl_put16(b + 2, (uint16_t)(n - 4 + 1));
    CHECK(one_frame(b, n + 1, &f) == CTL_ERR);
    if (n == 4) return;
    ctl_put16(b + 2, (uint16_t)(n - 4 - 1));
    CHECK(one_frame(b, n - 1, &f) == CTL_ERR);
}

static void frames(void) {
    uint8_t b[1500];
    ctl_frame_t f;
    size_t n = ctl_put_ping(b, 4);
    CHECK(n == 4 && b[0] == 1 && ctl_put_ping(b, 3) == 0);
    frame_strict(b, n, true);
    b[1] = 1;                                    /* an undefined flag */
    CHECK(one_frame(b, n, &f) == CTL_ERR);

    n = ctl_put_padding(b, sizeof(b), 10);
    CHECK(n == 14 && one_frame(b, n, &f) == 1 && f.type == CTL_F_PADDING && ctl_put_padding(b, 13, 10) == 0);
    b[8] = 1;
    CHECK(one_frame(b, n, &f) == CTL_ERR);

    n = ctl_put_close(b, sizeof(b), 0x0102, "bye");
    CHECK(n == 9 && b[0] == 3 && b[3] == 5 && b[4] == 1 && b[5] == 2 && one_frame(b, n, &f) == 1 && f.u.close.code == 0x0102 && f.u.close.text_len == 3 && memcmp(f.u.close.text, "bye", 3) == 0);
    char text[200];
    memset(text, 'x', sizeof(text));
    text[199] = '\0';
    CHECK(ctl_put_close(b, sizeof(b), 1, text) == 4 + 2 + 128 && one_frame(b, 134, &f) == 1 && ctl_put_close(b, 133, 1, text) == 0);
    b[3]++;                                      /* 129 bytes of text */
    CHECK(one_frame(b, 135, &f) == CTL_ERR);

    n = ctl_put_stream_hdr(b, sizeof(b), 0x01020304, 0x1122334455667788ULL, 5, true);
    CHECK(n == 16 && b[0] == 0x10 && b[1] == 1 && ctl_get16(b + 2) == 17 && ctl_get32(b + 4) == 0x01020304 && ctl_get64(b + 8) == 0x1122334455667788ULL);
    memcpy(b + 16, "hello", 5);
    CHECK(one_frame(b, 21, &f) == 1 && f.u.stream.fin && f.u.stream.len == 5 && f.u.stream.off == 0x1122334455667788ULL && memcmp(f.u.stream.data, "hello", 5) == 0);
    b[1] = 2;
    CHECK(one_frame(b, 21, &f) == CTL_ERR);
    b[1] = 0;
    CHECK(one_frame(b, 21, &f) == 1 && !f.u.stream.fin);
    ctl_put64(b + 8, UINT64_MAX - 4);            /* the end does not fit into 64 bits */
    CHECK(one_frame(b, 21, &f) == CTL_ERR);
    CHECK(ctl_put_stream_hdr(b, 20, 1, 0, 5, false) == 0 && ctl_put_stream_hdr(b, 1168, 1, 0, 1152, false) == 16 && ctl_put_stream_hdr(b, 1168, 1, 0, 1153, false) == 0);
    CHECK(ctl_put_stream_hdr(b, SIZE_MAX, 1, 0, 70000, false) == 0);

    n = ctl_put_max_data(b, sizeof(b), 1, 77);
    CHECK(n == 13 && b[0] == 0x11 && b[4] == 1 && ctl_get64(b + 5) == 77 && ctl_put_max_data(b, 12, 1, 77) == 0);
    frame_strict(b, n, true);
    b[4] = 2;
    CHECK(one_frame(b, n, &f) == CTL_ERR);

    n = ctl_put_max_stream(b, sizeof(b), 9, 78);
    CHECK(n == 16 && b[0] == 0x12 && ctl_get32(b + 4) == 9 && ctl_get64(b + 8) == 78 && ctl_put_max_stream(b, 15, 9, 78) == 0);
    frame_strict(b, n, true);

    n = ctl_put_reset(b, sizeof(b), 9, 8, 79);
    CHECK(n == 18 && b[0] == 0x13 && ctl_get32(b + 4) == 9 && ctl_get16(b + 8) == 8 && ctl_get64(b + 10) == 79 && ctl_put_reset(b, 17, 9, 8, 79) == 0);
    frame_strict(b, n, true);
    CHECK(one_frame(b, n, &f) == 1 && f.u.reset.id == 9 && f.u.reset.code == 8 && f.u.reset.final_size == 79);

    n = ctl_put_stop(b, sizeof(b), 9, 8);
    CHECK(n == 10 && b[0] == 0x14 && ctl_get32(b + 4) == 9 && ctl_get16(b + 8) == 8 && ctl_put_stop(b, 9, 9, 8) == 0);
    frame_strict(b, n, true);

    for (int t = 0; t < 256; t++) {              /* unknown types */
        if (t <= 3 || (t >= 0x10 && t <= 0x14)) continue;
        b[0] = (uint8_t)t;
        b[1] = b[2] = b[3] = 0;
        CHECK(one_frame(b, 4, &f) == CTL_ERR);
    }
    for (int t = 0; t < 32; t++) CHECK(ctl_frame_eliciting((uint8_t)t) == (t == 1 || t >= 0x10));

    size_t off = 0;                              /* several frames in one packet */
    n = ctl_put_ping(b, sizeof(b));
    n += ctl_put_stop(b + n, sizeof(b) - n, 1, 2);
    CHECK(ctl_frame_next(b, n, &off, &f) == 1 && f.type == CTL_F_PING && ctl_frame_next(b, n, &off, &f) == 1 && f.type == CTL_F_STOP_STREAM && off == n && ctl_frame_next(b, n, &off, &f) == 0);
}

static void ack_frames(void) {
    uint8_t b[1500];
    ctl_frame_t f;
    ctl_ack_t a = { .largest = 1000, .delay_us = 7, .first_len = 3, .n = 2 };
    a.r[0].gap = 1;
    a.r[0].len = 2;
    a.r[1].gap = 4;
    a.r[1].len = 5;
    const size_t n = ctl_put_ack(b, sizeof(b), &a);
    CHECK(n == 4 + 17 + 16 && b[0] == 2 && ctl_get64(b + 4) == 1000 && ctl_get32(b + 12) == 7 && ctl_get32(b + 16) == 3 && b[20] == 2 && ctl_get32(b + 21) == 1 && ctl_get32(b + 25) == 2 && ctl_get32(b + 33) == 5);
    CHECK(one_frame(b, n, &f) == 1 && f.u.ack.largest == 1000 && f.u.ack.n == 2 && f.u.ack.r[1].gap == 4 && f.u.ack.r[1].len == 5);
    frame_strict(b, n, true);
    CHECK(ctl_put_ack(b, 20, &a) == 0 && ctl_put_ack(b, 21, &a) == 21 && b[20] == 0 && ctl_put_ack(b, 36, &a) == 29 && one_frame(b, 29, &f) == 1 && f.u.ack.n == 1);
    static const struct { uint64_t largest; uint32_t first, gap, len; bool ok; } T[] = {
        { 9, 10, 0, 0, true }, { 9, 11, 0, 0, false }, { 9, 0, 0, 0, false }, { 9, 1, 1, 8, true }, { 9, 1, 1, 9, false }, { 9, 1, 0, 1, false },
        { 9, 1, 1, 0, false }, { 9, 1, 9, 1, false }, { 9, 1, UINT32_MAX, UINT32_MAX, false }, { UINT64_MAX, 1, 1, 1, false }, { UINT64_MAX - 1, 1, 1, 1, true },
    };
    for (size_t i = 0; i < sizeof(T) / sizeof(T[0]); i++) {
        ctl_ack_t x = { .largest = T[i].largest, .first_len = T[i].first, .n = T[i].gap || T[i].len };
        x.r[0].gap = T[i].gap;
        x.r[0].len = T[i].len;
        CHECK((one_frame(b, ctl_put_ack(b, sizeof(b), &x), &f) == 1) == T[i].ok);
    }
    memset(b, 0, sizeof(b));                     /* 32 ranges */
    b[0] = 2;
    ctl_put16(b + 2, 17 + 32 * 8);
    ctl_put64(b + 4, 100000);
    ctl_put32(b + 16, 1);
    b[20] = 32;
    for (int i = 0; i < 64; i++) ctl_put32(b + 21 + 4 * i, 1);
    CHECK(one_frame(b, 4 + 17 + 32 * 8, &f) == CTL_ERR);
    b[20] = 31;
    ctl_put16(b + 2, 17 + 31 * 8);
    CHECK(one_frame(b, 4 + 17 + 31 * 8, &f) == 1);
}

static void envelopes(void) {
    uint8_t b[40];
    ctl_env_t e = { .kind = 1, .op = 0x0202, .body_len = 65496, .deadline_ms = 1000 }, g;
    for (int i = 0; i < 16; i++) e.request_id[i] = (uint8_t)(i + 1);
    ctl_env_put(b, &e);
    CHECK(b[0] == 1 && b[1] == 1 && ctl_get16(b + 2) == 0x0202 && ctl_get32(b + 8) == 65496 && ctl_get32(b + 12) == 1000 && b[16] == 1 && b[31] == 16 && ctl_is_zero(b + 32, 8));
    CHECK(ctl_env_get(b, &g) == CTL_OK && g.kind == e.kind && g.op == e.op && g.status == 0 && g.flags == 0 && g.body_len == e.body_len && g.deadline_ms == e.deadline_ms &&
          memcmp(g.request_id, e.request_id, sizeof(e.request_id)) == 0);
#define ENV(field, value, ok) do { g = e; g.field = (value); ctl_env_put(b, &g); CHECK((ctl_env_get(b, &g) == CTL_OK) == (ok)); } while (0)
    ENV(body_len, 65497, false);
    ENV(deadline_ms, 999, false);
    ENV(deadline_ms, 600000, true);
    ENV(deadline_ms, 600001, false);
    ENV(status, 1, false);
    ENV(flags, 1, false);
    ENV(kind, 0, false);
    ENV(kind, 3, false);
    e = (ctl_env_t){ .kind = 2, .op = 1, .status = 14, .flags = 1, .body_len = 1048536 };
    ENV(op, 2, true);
    ENV(body_len, 1048537, false);
    ENV(status, 15, false);
    ENV(flags, 2, false);
    ctl_env_put(b, &e);
    b[1] = 2;
    CHECK(ctl_env_get(b, &g) != CTL_OK);
    b[1] = 1;
    b[39] = 1;
    CHECK(ctl_env_get(b, &g) != CTL_OK);
}

static void tlvs(void) {
    static const struct { uint16_t tag; uint32_t min, max; } T[] = {         /* the table of 12.2 */
        { 0x8001, 1, 1004 }, { 0x8002, 1, 63 }, { 0x8003, 4, 4 }, { 0x8004, 4, 4 }, { 0x8005, 16, 16 }, { 0x8006, 0, 1100 }, { 0x8007, 0, 255 }, { 0x8008, 4, 4 },
        { 0x8010, 16, 16 }, { 0x8011, 16, 16 }, { 0x8012, 2592, 2592 }, { 0x8013, 16, 16 }, { 0x8014, 4627, 4627 }, { 0x8015, 4627, 4627 },
        { 0x8020, 1, 63 }, { 0x8021, 48, 48 }, { 0x8022, 4, 4 }, { 0x8024, 48, 48 },
    };
    static uint8_t b[70000], v[5000];
    size_t o;
    for (size_t i = 0; i < sizeof(T) / sizeof(T[0]); i++) {
        for (uint32_t n = T[i].min ? T[i].min - 1 : 0; n <= T[i].max + 1; n = n < T[i].min ? T[i].min : n < T[i].max ? T[i].max : n + 1) {
            o = 0;
            CHECK(ctl_tlv_put(b, sizeof(b), &o, T[i].tag, v, n) == CTL_OK && o == 6 + (size_t)n);
            CHECK((ctl_tlv_check(exact(b, o), o) == CTL_OK) == (n >= T[i].min && n <= T[i].max));
        }
        o = 0;
        CHECK(ctl_tlv_put(b, sizeof(b), &o, T[i].tag, v, T[i].min) == CTL_OK && ctl_tlv_put(b, sizeof(b), &o, T[i].tag, v, T[i].min) == CTL_OK && ctl_tlv_check(b, o) != CTL_OK);     /* twice */
    }
    o = 0;
    CHECK(ctl_tlv_put(b, sizeof(b), &o, 0x8abc, v, 1) == CTL_OK && ctl_tlv_check(b, o) != CTL_OK);       /* must be understood */
    b[0] = 0x0a;
    CHECK(ctl_tlv_check(b, o) == CTL_OK && ctl_tlv_put(b, sizeof(b), &o, 0x0abc, v, 1) == CTL_OK && ctl_tlv_check(b, o) == CTL_OK);
    for (size_t k = 1; k < 7; k++) CHECK(ctl_tlv_check(exact(b, k), k) != CTL_OK);
    CHECK(ctl_tlv_check(b, 0) == CTL_OK);

    /* NAMED_* */
    uint8_t u[8];
    const uint8_t *name, *val;
    size_t nl, vl;
    ctl_tlv_t t;
    ctl_put64(u, 42);
    o = 0;
    CHECK(ctl_tlv_put_named(b, sizeof(b), &o, CTL_T_NAMED_U64, "queries", u, 8) == CTL_OK && ctl_tlv_put_named(b, sizeof(b), &o, CTL_T_NAMED_I64, "drift", u, 8) == CTL_OK
          && ctl_tlv_put_named(b, sizeof(b), &o, CTL_T_NAMED_TEXT, "v", "", 0) == CTL_OK && ctl_tlv_put_named(b, sizeof(b), &o, CTL_T_NAMED_BOOL, "b", "\1", 1) == CTL_OK
          && ctl_tlv_put_u32(b, sizeof(b), &o, CTL_T_LIMIT, 0x01020304) == CTL_OK && ctl_tlv_check(b, o) == CTL_OK);
    CHECK(ctl_tlv_find(b, o, CTL_T_NAMED_U64, &t));
    ctl_tlv_named(&t, &name, &nl, &val, &vl);
    CHECK(nl == 7 && memcmp(name, "queries", 7) == 0 && vl == 8 && ctl_get64(val) == 42);
    CHECK(ctl_tlv_find(b, o, CTL_T_LIMIT, &t) && ctl_get32(t.val) == 0x01020304 && !ctl_tlv_find(b, o, CTL_T_ZONE, &t));
    static const struct { uint16_t tag; const char *v; size_t n; bool ok; } N[] = {
        { 0x0020, "\1a12345678", 10, true }, { 0x0020, "\1a1234567", 9, false }, { 0x0021, "\1a123456789", 11, false }, { 0x0020, "\0" "123456789", 10, false },
        { 0x0020, "\2a12345678", 10, false }, { 0x0022, "\1", 1, false }, { 0x0022, "\2a", 2, false }, { 0x0022, "\1a", 2, true },
        { 0x0023, "\1a\0", 3, true }, { 0x0023, "\1a\2", 3, false }, { 0x0023, "\1a\1\1", 4, false }, { 0x0020, "", 0, false },
    };
    for (size_t i = 0; i < sizeof(N) / sizeof(N[0]); i++) {
        o = 0;
        CHECK(ctl_tlv_put(b, sizeof(b), &o, N[i].tag, N[i].v, N[i].n) == CTL_OK && (ctl_tlv_check(exact(b, o), o) == CTL_OK) == N[i].ok);
    }
    char longname[257];
    memset(longname, 'n', 256);
    longname[256] = '\0';
    o = 0;
    CHECK(ctl_tlv_put_named(b, sizeof(b), &o, 0x20, longname, u, 8) != CTL_OK && ctl_tlv_put_named(b, sizeof(b), &o, 0x20, "", u, 8) != CTL_OK);
    longname[255] = '\0';
    CHECK(ctl_tlv_put_named(b, sizeof(b), &o, 0x20, longname, u, 8) == CTL_OK && ctl_tlv_check(b, o) == CTL_OK);
    for (size_t cap = 0; cap < 15; cap++) {      /* no room */
        o = 0;
        CHECK(ctl_tlv_put_named(b, cap, &o, 0x20, "a", u, 8) != CTL_OK || cap >= 16);
        CHECK((ctl_tlv_put(b, cap, &o, 0x10, u, 8) == CTL_OK) == (cap >= 14));
    }
    o = 20;
    CHECK(ctl_tlv_put(b, 10, &o, 0x10, u, 8) != CTL_OK && ctl_tlv_put_named(b, 10, &o, 0x20, "a", u, 8) != CTL_OK);

    /* RECORD: one level, and its content follows the same rules */
    uint8_t in[64], mid[128];
    size_t oi = 0, om = 0;
    CHECK(ctl_tlv_put(in, sizeof(in), &oi, CTL_T_ZONE, "example.test", 12) == CTL_OK);
    o = 0;
    CHECK(ctl_tlv_put(b, sizeof(b), &o, CTL_T_RECORD, in, oi) == CTL_OK && ctl_tlv_put(b, sizeof(b), &o, CTL_T_RECORD, in, oi) == CTL_OK && ctl_tlv_check(b, o) == CTL_OK);
    CHECK(ctl_tlv_put(mid, sizeof(mid), &om, CTL_T_RECORD, in, oi) == CTL_OK);
    o = 0;
    CHECK(ctl_tlv_put(b, sizeof(b), &o, CTL_T_RECORD, mid, om) == CTL_OK && ctl_tlv_check(b, o) != CTL_OK);
    o = 0;
    CHECK(ctl_tlv_put(b, sizeof(b), &o, CTL_T_RECORD, in, oi - 1) == CTL_OK && ctl_tlv_check(b, o) != CTL_OK);

    o = 0;                                       /* 4,096 TLVs, those inside a RECORD included */
    for (int i = 0; i < 4096; i++) CHECK(ctl_tlv_put(b, sizeof(b), &o, 0x0abc, v, 0) == CTL_OK);
    CHECK(ctl_tlv_check(b, o) == CTL_OK && ctl_tlv_put(b, sizeof(b), &o, 0x0abc, v, 0) == CTL_OK && ctl_tlv_check(b, o) != CTL_OK);
}

static void bulk_messages(void) {
    static const struct { uint8_t type; uint32_t min, max, step; } T[] = {
        { 1, 64, 64, 1 }, { 2, 160, 160, 1 }, { 3, 136, 136, 1 }, { 4, 57, 56 + 1048576, 1 }, { 5, 12, 12, 1 }, { 6, 10, 2050, 8 }, { 7, 50, 50, 1 }, { 8, 2, 2050, 1 }, { 9, 16, 16, 1 },
    };
    uint8_t h[8], b[CTL_BULK_CTRL_MAX], type;
    uint32_t len;
    for (size_t i = 0; i < 9; i++) {
        for (uint32_t n = T[i].min - 1; n <= T[i].max + 1; n = n < T[i].min ? T[i].min : n < T[i].max ? T[i].max : n + 1) {
            ctl_bulk_hdr_put(h, T[i].type, n);
            CHECK(h[0] == T[i].type && ctl_get32(h + 4) == n);
            CHECK((ctl_bulk_hdr_get(h, &type, &len) == CTL_OK) == (n >= T[i].min && n <= T[i].max));
        }
        ctl_bulk_hdr_put(h, T[i].type, T[i].min);
        for (int k = 1; k < 4; k++) {
            h[k] = 1;
            CHECK(ctl_bulk_hdr_get(h, &type, &len) != CTL_OK);
            h[k] = 0;
        }
    }
    ctl_bulk_hdr_put(h, 6, 11);
    CHECK(ctl_bulk_hdr_get(h, &type, &len) != CTL_OK);
    ctl_bulk_hdr_put(h, 0, 12);
    CHECK(ctl_bulk_hdr_get(h, &type, &len) != CTL_OK);
    ctl_bulk_hdr_put(h, 10, 12);
    CHECK(ctl_bulk_hdr_get(h, &type, &len) != CTL_OK);

    ctl_bulk_desc_t d = { .object_type = 0xff00, .status = 8, .hash_alg = 1, .chunk_size = 65536, .total_len = 0x0102030405ULL, .start_chunk = 0x0a0b };
    ctl_bulk_msg_t m;
    t_fill(d.transfer_id, 16);
    t_fill(d.object_id, 48);
    t_fill(d.object_hash, 48);
    t_fill(d.chunk_root, 48);
    CHECK(ctl_bulk_put_desc(b, CTL_B_GET, &d) == 72 && ctl_get16(b + 8) == 0xff00 && ctl_get32(b + 12) == 65536 && memcmp(b + 16, d.object_id, 48) == 0 && ctl_get64(b + 64) == 0x0a0b);
    CHECK(ctl_bulk_body_get(1, b + 8, 64, &m) == CTL_OK && m.u.desc.start_chunk == 0x0a0b && ctl_bulk_body_get(1, b + 8, 63, &m) != CTL_OK);
    b[10] = 1;
    CHECK(ctl_bulk_body_get(1, b + 8, 64, &m) != CTL_OK);
    CHECK(ctl_bulk_put_desc(b, CTL_B_PUT, &d) == 168 && b[10] == 1 && ctl_get32(b + 12) == 65536 && ctl_get64(b + 16) == 0x0102030405ULL && memcmp(b + 24, d.object_id, 48) == 0
          && memcmp(b + 72, d.object_hash, 48) == 0 && memcmp(b + 120, d.chunk_root, 48) == 0);
    CHECK(ctl_bulk_body_get(2, b + 8, 160, &m) == CTL_OK && m.u.desc.total_len == d.total_len && memcmp(m.u.desc.chunk_root, d.chunk_root, 48) == 0);
    b[11] = 1;
    CHECK(ctl_bulk_body_get(2, b + 8, 160, &m) != CTL_OK);
    CHECK(ctl_bulk_put_desc(b, CTL_B_HEADER, &d) == 144 && memcmp(b + 8, d.transfer_id, 16) == 0 && ctl_get16(b + 24) == 0xff00 && b[26] == 1 && ctl_get32(b + 28) == 65536
          && ctl_get64(b + 32) == d.total_len && memcmp(b + 40, d.object_hash, 48) == 0 && memcmp(b + 88, d.chunk_root, 48) == 0 && ctl_get64(b + 136) == 0x0a0b);
    CHECK(ctl_bulk_body_get(3, b + 8, 136, &m) == CTL_OK && memcmp(m.u.desc.transfer_id, d.transfer_id, 16) == 0 && m.u.desc.start_chunk == 0x0a0b);
    b[27] = 1;
    CHECK(ctl_bulk_body_get(3, b + 8, 136, &m) != CTL_OK);
    CHECK(ctl_bulk_put_desc(b, CTL_B_ACCEPT, &d) == 24 && ctl_get16(b + 8) == 8 && ctl_get32(b + 12) == 65536 && ctl_get64(b + 16) == 0x0a0b);
    CHECK(ctl_bulk_body_get(9, b + 8, 16, &m) == CTL_OK && m.u.desc.status == 8);
    b[9] = 15;                                   /* no such status */
    CHECK(ctl_bulk_body_get(9, b + 8, 16, &m) != CTL_OK);
    CHECK(ctl_bulk_put_desc(b, CTL_B_END, &d) == 0);

    CHECK(ctl_bulk_put_end(b, CTL_END_PARTIAL, 0, 7) == 20 && b[8] == 1 && ctl_get64(b + 12) == 7 && ctl_bulk_body_get(5, b + 8, 12, &m) == CTL_OK && m.u.end.end == 1 && m.u.end.next_chunk == 7);
    b[8] = 3;
    CHECK(ctl_bulk_body_get(5, b + 8, 12, &m) != CTL_OK);
    b[8] = 0;
    b[9] = 1;
    CHECK(ctl_bulk_body_get(5, b + 8, 12, &m) != CTL_OK);
    const uint64_t ix[2] = { 3, 0x0102030405060708ULL };
    CHECK(ctl_bulk_put_nack(b, ix, 2) == 26 && ctl_get16(b + 8) == 2 && ctl_get64(b + 18) == ix[1] && ctl_bulk_body_get(6, b + 8, 18, &m) == CTL_OK && m.u.nack.n == 2 && ctl_get64(m.u.nack.idx) == 3);
    b[9] = 3;
    CHECK(ctl_bulk_body_get(6, b + 8, 18, &m) != CTL_OK && ctl_bulk_body_get(6, b + 8, 2, &m) != CTL_OK);
    CHECK(ctl_bulk_put_done(b, 10, d.object_hash) == 58 && ctl_bulk_body_get(7, b + 8, 50, &m) == CTL_OK && m.u.done.status == 10 && memcmp(m.u.done.hash, d.object_hash, 48) == 0);
    CHECK(ctl_bulk_body_get(8, b + 8, 1, &m) != CTL_OK && ctl_bulk_body_get(8, b + 8, 5, &m) == CTL_OK && m.u.ext.len == 3);
    CHECK(ctl_bulk_body_get(4, b + 8, 55, &m) != CTL_OK && ctl_bulk_body_get(4, b + 8, 56, &m) == CTL_OK && ctl_bulk_body_get(77, b + 8, 56, &m) != CTL_OK);
    CHECK(CTL_BULK_CTRL_MAX == 8 + 2 + 8 * 256);
    for (uint32_t s = 1; s && s <= 1u << 22; s <<= 1) CHECK(ctl_chunk_size_ok(s) == (s >= 16384 && s <= 1048576) && !ctl_chunk_size_ok(s + 16384 + 1));
}

static void status_names(void) {
    CHECK(strcmp(ctl_status_name(0), "ok") == 0 && strcmp(ctl_status_name(14), "too-large") == 0 && strcmp(ctl_status_name(15), "unknown") == 0);
}

static void random_input(void) {
    static uint8_t b[1500];
    for (int i = 0; i < 200000; i++) {
        const size_t n = t_rand() % 80;
        t_fill(b, n);
        if (n > 4 && i % 2) { b[1] = 0; b[2] = 0; b[3] = (uint8_t)(t_rand() % n); b[0] = (uint8_t)(t_rand() % 2 ? 0x10 + t_rand() % 5 : t_rand() % 4); }
        const uint8_t *p = exact(b, n);
        ctl_frame_t f;
        size_t off = 0;
        while (ctl_frame_next(p, n, &off, &f) == 1) CHECK(off <= n);
        ctl_tlv_check(p, n);
        ctl_frag_t g;
        ctl_frag_parse(p, n, &g);
        ctl_bulk_msg_t m;
        if (n > 1) ctl_bulk_body_get(b[0] % 12, p, n, &m);
    }
    exact(b, 0);
}

int main(void) {
    printf("test_ctl_wire\n");
    RUN(integers_addresses_names);
    RUN(handshake_datagrams);
    RUN(params);
    RUN(data_header);
    RUN(frames);
    RUN(ack_frames);
    RUN(envelopes);
    RUN(tlvs);
    RUN(bulk_messages);
    RUN(status_names);
    RUN(random_input);
    printf("PASS: test_ctl_wire\n");
    return 0;
}
