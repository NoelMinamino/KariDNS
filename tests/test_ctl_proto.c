/*
 * test_ctl_proto.c - budgets, reassembly, replay state, handshake, enrollment, rotation and revocation of the control channel, against
 * docs/kdctl1-spec.md 7 to 10.  The state machines run with the toy algorithms of ctl_fake_pq.h on every libcrypto, and once more with ML-KEM and
 * ML-DSA where OpenSSL has them.
 */
#include "ctl_world.h"

/* ================================================= budgets (8.3, 8.4) ================================================= */

static void buckets(void) {
    const ctl_rate_t r = { 4, CTL_SEC, 12 };
    ctl_bucket_t b;
    ctl_bucket_fill(&b, r, 5 * CTL_SEC);
    for (int i = 0; i < 12; i++) CHECK(ctl_bucket_take(&b, r, 5 * CTL_SEC, 1));
    CHECK(!ctl_bucket_take(&b, r, 5 * CTL_SEC, 1) && !ctl_bucket_take(&b, r, 5 * CTL_SEC + 249999, 1));
    CHECK(ctl_bucket_take(&b, r, 5 * CTL_SEC + 250000, 1) && !ctl_bucket_take(&b, r, 5 * CTL_SEC + 250000, 1));
    CHECK(!ctl_bucket_take(&b, r, 4 * CTL_SEC, 1));                      /* a clock that goes back gives nothing, and takes nothing */
    CHECK(ctl_bucket_take(&b, r, 5 * CTL_SEC + 500000, 1));
    unsigned n = 0;                                                      /* no fraction is lost in small steps */
    ctl_bucket_fill(&b, r, 0);
    for (uint64_t t = 0; t < 100 * CTL_SEC; t += 7) n += ctl_bucket_take(&b, r, t, 1);
    CHECK(n == 12 + 399);
    ctl_bucket_fill(&b, r, 0);
    CHECK(ctl_bucket_take(&b, r, 0, 12) && ctl_bucket_take(&b, r, UINT64_MAX, 12) && !ctl_bucket_ready(&b, r, UINT64_MAX, 1));     /* no overflow */
}

static ctl_addr_t v4(uint8_t a, uint8_t b, uint16_t port) { return (ctl_addr_t){ .family = 4, .addr = { 203, 0, a, b }, .port = port }; }

static void budgets(void) {
    static ctl_budget_t b;
    static ctl_loc_budget_t l[600];
    const uint64_t key[2] = { 1, 2 };
    uint64_t t = 50 * CTL_SEC;
    ctl_addr_t s = v4(1, 1, 1), g = v4(1, 2, 2);
    unsigned n;
    /* tags: 12 guaranteed, then the cap of the locator: 12 of the 24 for anyone, 12 for the last good source only */
    ctl_budget_init(&b, key, t);
    ctl_loc_budget_init(&l[0], t);
    l[0].good = g;
    for (n = 0; ctl_budget_tag(&b, &l[0], &s, t); n++) {}
    CHECK(n == 12 + 12 && b.tag_guarantee_used == 12 && b.tag_shared_used == 12);
    g.port = 9;                                                          /* the address counts, not the port */
    for (n = 0; ctl_budget_tag(&b, &l[0], &g, t); n++) {}
    CHECK(n == 12);
    t += 10 * CTL_SEC;                                                   /* steady: 4 + 30 per second; with the good source 4 + 50 */
    for (n = 0; ctl_budget_tag(&b, &l[0], &s, t); n++) {}
    unsigned rate = 0;
    for (int i = 0; i < 1000; i++) for (t += 10000; ctl_budget_tag(&b, &l[0], &s, t); rate++) {}
    CHECK(rate >= 338 && rate <= 342);
    /* the shared pool is empty: every locator still has its guarantee (8.3) */
    ctl_budget_init(&b, key, t);
    for (int i = 0; i < 600; i++) ctl_loc_budget_init(&l[i], t);
    for (int i = 0; i < 100; i++) while (ctl_budget_tag(&b, &l[i], &s, t)) {}
    CHECK(b.tag_shared_used == 500);
    for (int i = 100; i < 600; i++) {
        for (n = 0; ctl_budget_tag(&b, &l[i], &s, t); n++) {}
        CHECK(n == 12);
    }
    /* verifications: 2 guaranteed, 4 of the cap for anyone and 4 for the good source; 16 per source over all locators; 50 in the pool */
    for (n = 0; ctl_budget_verify(&b, &l[0], &s, t); n++) {}
    CHECK(n == 2 + 4);
    l[0].good = s;
    for (n = 0; ctl_budget_verify(&b, &l[0], &s, t); n++) {}
    CHECK(n == 4);
    for (int i = 1; i < 20; i++) while (ctl_budget_verify(&b, &l[i], &s, t)) {}
    CHECK(b.ver_shared_used == 16 && b.ver_guarantee_used == 40);        /* the guarantee does not count for the source */
    for (unsigned i = 20; i < 200; i++) {
        const ctl_addr_t x = v4(2, (uint8_t)i, 1);
        while (ctl_budget_verify(&b, &l[i], &x, t)) {}
    }
    CHECK(b.ver_shared_used == 50 && b.ver_guarantee_used == 400);
    CHECK(!ctl_budget_verify(&b, &l[0], &s, t + 5 * CTL_SEC - 1) || b.ver_shared_used > 50);
    ctl_addr_t v6 = { .family = 6, .addr = { 0x20, 1 }, .port = 1 };
    CHECK(ctl_budget_verify(&b, &l[300], &v6, t));

    ctl_peer_budget_t p, q;
    ctl_budget_init(&b, key, t);
    ctl_peer_budget_init(&p, t);
    ctl_peer_budget_init(&q, t);
    for (n = 0; ctl_budget_handshake(&b, &p, t); n++) {}
    CHECK(n == 4 && ctl_budget_handshake(&b, &q, t));
    for (n = 0; ctl_budget_handshake(&b, NULL, t); n++) {}
    CHECK(n == 15 && !ctl_budget_handshake(&b, &q, t));                  /* 20 in all; a refusal by the shared bucket costs the peer nothing */
    CHECK(ctl_budget_handshake(&b, &q, t + 50000) && ctl_budget_handshake(&b, &q, t + 100000) && ctl_budget_handshake(&b, &q, t + 150000) && !ctl_budget_handshake(&b, &q, t + 200000));
    for (n = 0; ctl_budget_rotate(&p, t); n++) {}
    CHECK(n == 3 && !ctl_budget_rotate(&p, t + 59 * CTL_SEC) && ctl_budget_rotate(&p, t + 60 * CTL_SEC));
    for (n = 0; ctl_budget_next_key(&b, t); n++) {}
    CHECK(n == 4 && ctl_budget_next_key(&b, t + 500000) && !ctl_budget_next_key(&b, t + 500000));
    for (n = 0; ctl_budget_clock_check(&b, t); n++) {}
    CHECK(n == 4);
    CHECK(ctl_budget_clock_log(&p, t) && !ctl_budget_clock_log(&p, t + 59 * CTL_SEC) && ctl_budget_clock_log(&p, t + 60 * CTL_SEC));
    for (n = 0; ctl_budget_rpc(&p, t); n++) {}
    CHECK(n == 100);
    ctl_bucket_t f;
    ctl_fail_budget_init(&f, t);
    for (n = 0; ctl_fail_budget_ok(&f, t); n++) ctl_fail_budget_failed(&f, t);
    CHECK(n == 200 && ctl_fail_budget_ok(&f, t + 10000));
    /* the governor: 1,000 rejected datagrams at once, then 20 ms of silence */
    for (n = 0; ctl_gov_may_read(&b, t) && n < 5000; n++) ctl_gov_rejected(&b, t);
    CHECK(n == 1001 && !ctl_gov_may_read(&b, t + 19999) && ctl_gov_may_read(&b, t + 20000) && ctl_gov_may_read(&b, t - CTL_SEC));
}

/* ================================================= reassembly at the responder (8.2) ================================================= */

static uint8_t g_body[CTL_BODY_MAX];

typedef struct { uint8_t d[CTL_DGRAM_MAX]; ctl_frag_t f; } frag_t;
static ctl_frag_t *frag(frag_t *o, uint8_t type, unsigned i, uint64_t ts, uint8_t loc, uint32_t hs) {
    uint8_t l[16] = { loc }, h[16] = { 0 };
    ctl_put32(h, hs);
    const size_t n = ctl_frag_put(o->d, type, i, ts, l, h, g_body);
    CHECK(ctl_frag_parse(o->d, n + 16, &o->f) == CTL_OK);
    return &o->f;
}

static void reassembly(void) {
    static ctl_reasm_t r;
    static frag_t x;
    const uint8_t *body;
    const ctl_addr_t a = v4(1, 1, 1000), dst = v4(9, 9, 953);
    uint64_t t = CTL_SEC;
    t_fill(g_body, sizeof(g_body));
    ctl_reasm_init(&r, 7);
    static const unsigned ORDER[2][8] = { { 3, 5, 0, 1, 4, 2 }, { 7, 6, 5, 4, 3, 2, 1, 0 } };
    for (int e = 0; e < 2; e++) {
        const uint8_t type = e ? CTL_EN1 : CTL_HS1;
        for (unsigned i = 0; i < ctl_frag_count(type); i++) {
            const int got = ctl_reasm_add(&r, t, &a, &dst, frag(&x, type, ORDER[e][i], 5, 1, 1), &body);
            CHECK(got == (i + 1 == ctl_frag_count(type)));
            if (got) CHECK(memcmp(body, g_body, ctl_body_len(type)) == 0);
            else CHECK(ctl_reasm_add(&r, t, &a, &dst, frag(&x, type, ORDER[e][i], 5, 1, 1), &body) == 0);     /* a duplicate */
        }
        CHECK(ctl_reasm_used(&r, NULL) == 0);
    }
    /* the first copy stays, nothing is compared */
    frag(&x, CTL_HS1, 0, 5, 1, 1);
    CHECK(ctl_reasm_add(&r, t, &a, &dst, &x.f, &body) == 0);
    x.d[100] ^= 1;
    CHECK(ctl_reasm_add(&r, t, &a, &dst, &x.f, &body) == 0);
    /* another timestamp in the same slot */
    CHECK(ctl_reasm_add(&r, t, &a, &dst, frag(&x, CTL_HS1, 1, 6, 1, 1), &body) == CTL_ERR);
    /* another port, destination or hs_id is another slot */
    ctl_addr_t b = a, dst2 = dst;
    b.port++;
    dst2.addr[3]++;
    CHECK(ctl_reasm_add(&r, t, &b, &dst, frag(&x, CTL_HS1, 1, 5, 1, 1), &body) == 0 && ctl_reasm_add(&r, t, &a, &dst2, frag(&x, CTL_HS1, 1, 5, 1, 1), &body) == 0
          && ctl_reasm_add(&r, t, &a, &dst, frag(&x, CTL_HS1, 1, 5, 1, 2), &body) == 0 && ctl_reasm_used(&r, NULL) == 4);
    for (unsigned i = 1; i < 6; i++) CHECK(ctl_reasm_add(&r, t, &a, &dst, frag(&x, CTL_HS1, i, 5, 1, 1), &body) == (i == 5));
    CHECK(memcmp(body, g_body, CTL_HS1_LEN) == 0);
    /* the lifetime of 2 s from the first fragment is not extended */
    ctl_reasm_init(&r, 0);
    for (unsigned i = 0; i < 5; i++) CHECK(ctl_reasm_add(&r, t + i * 400000, &a, &dst, frag(&x, CTL_HS1, i, 5, 1, 1), &body) == 0);
    CHECK(ctl_reasm_add(&r, t + 2 * CTL_SEC, &a, &dst, frag(&x, CTL_HS1, 5, 5, 1, 1), &body) == 0 && r.expired == 1);
    /* 4 slots for a source in one locator, 8 for a locator, 2 for enrollment */
    ctl_reasm_init(&r, 3);
    for (uint32_t i = 0; i < 20; i++) ctl_reasm_add(&r, t, &a, &dst, frag(&x, CTL_HS1, 0, 5, 1, i), &body);
    CHECK(ctl_reasm_used(&r, NULL) == 4);
    for (uint32_t i = 0; i < 20; i++) ctl_reasm_add(&r, t, &a, &dst, frag(&x, CTL_HS1, 0, 5, 2, i), &body);
    CHECK(ctl_reasm_used(&r, NULL) == 8);                                /* the same source with another locator */
    for (uint32_t i = 0; i < 40; i++) {
        const ctl_addr_t s = v4(3, (uint8_t)i, 1);
        ctl_reasm_add(&r, t, &s, &dst, frag(&x, CTL_HS1, 0, 5, 1, i), &body);
    }
    const uint8_t l1[16] = { 1 }, l2[16] = { 2 };
    CHECK(ctl_reasm_used(&r, l1) == 8 && ctl_reasm_used(&r, l2) == 4);
    for (uint32_t i = 0; i < 40; i++) {
        const ctl_addr_t s = v4(3, (uint8_t)i, 1);
        ctl_reasm_add(&r, t, &s, &dst, frag(&x, CTL_EN1, 0, 5, 3, i), &body);
    }
    CHECK(ctl_reasm_used(&r, NULL) == 14);
    frag(&x, CTL_HS1, 0, 9, 1, 1000);
    ctl_reasm_add(&r, t, &a, &dst, &x.f, &body);
    ctl_reasm_drop(&r, l1, 5);                                           /* S10: only the older ones */
    CHECK(ctl_reasm_used(&r, l1) == 1);
    ctl_reasm_drop(&r, l1, UINT64_MAX);
    CHECK(ctl_reasm_used(&r, l1) == 0);
    /* a full table: 62 other locators, two of them with more than one slot, never push out the genuine one, whatever the burst */
    for (int round = 0; round < 50; round++) {
        ctl_reasm_init(&r, t_rand());
        CHECK(ctl_reasm_add(&r, t, &a, &dst, frag(&x, CTL_HS1, 0, 5, 200, 1), &body) == 0);
        for (uint32_t i = 0; i < 1000; i++) {
            const ctl_addr_t s = v4((uint8_t)(i >> 8), (uint8_t)i, 1);
            ctl_reasm_add(&r, t, &s, &dst, frag(&x, CTL_HS1, 0, 5, (uint8_t)(1 + t_rand() % 62), i), &body);
        }
        const uint8_t lg[16] = { 200 };
        CHECK(ctl_reasm_used(&r, lg) == 1 && ctl_reasm_used(&r, NULL) == 64);
    }
}

/* ================================================= candidates at the initiator (7.1) ================================================= */

static void cand_put(ctl_cand_t *c, unsigned i, uint8_t variant, bool want) {
    static frag_t x;
    frag(&x, c->type, i, 5, 1, 1);
    memset(x.d + CTL_FRAG_HDR, variant, x.f.data_len);
    x.d[CTL_FRAG_HDR] = (uint8_t)i;
    CHECK(ctl_cand_add(c, &x.f) == want);
}

static void candidates(void) {
    static ctl_cand_t c;
    static uint8_t body[CTL_BODY_MAX];
    static bool seen[4096];
    unsigned pair, n = 0;
    ctl_cand_init(&c, CTL_HS2);
    memset(seen, 0, sizeof(seen));
    for (uint8_t v = 0; v < 4; v++) {                                    /* all 4^6 combinations, each once, whatever the order of arrival */
        for (unsigned i = 0; i < 6; i++) {
            cand_put(&c, (i + v) % 6, v, true);
            cand_put(&c, (i + v) % 6, v, false);
            while (ctl_cand_next(&c, body, &pair)) {
                unsigned id = 0;
                for (unsigned k = 0; k < 6; k++) {
                    CHECK(body[k * 1136] == k);
                    id = id * 4 + body[k * 1136 + 1];
                }
                CHECK(!seen[id] && pair == body[1] * 4u + body[1137]);
                seen[id] = true;
                n++;
            }
        }
    }
    CHECK(n == 4096 && c.dropped == 0);
    cand_put(&c, 2, 9, false);                                           /* the fifth */
    CHECK(c.dropped == 1 && !ctl_cand_next(&c, body, &pair));
    /* a discarded pair (ct, x_R) */
    ctl_cand_init(&c, CTL_HS2);
    for (unsigned i = 0; i < 6; i++) cand_put(&c, i, 0, true);
    CHECK(ctl_cand_next(&c, body, &pair) && pair == 0 && !ctl_cand_next(&c, body, &pair));
    ctl_cand_bad_pair(&c, 0);
    cand_put(&c, 5, 1, true);
    CHECK(!ctl_cand_next(&c, body, &pair));                              /* the same pair with another tail is not tried */
    cand_put(&c, 0, 1, true);
    n = 0;
    while (ctl_cand_next(&c, body, &pair)) n += pair == 4;
    CHECK(n == 2);
    /* two versions of fragment 1 that differ only behind x_R are one pair */
    static frag_t x;
    ctl_cand_init(&c, CTL_HS2);
    for (unsigned i = 0; i < 6; i++) cand_put(&c, i, 0, true);
    CHECK(ctl_cand_next(&c, body, &pair));
    frag(&x, CTL_HS2, 1, 5, 1, 1);
    memset(x.d + CTL_FRAG_HDR, 0, x.f.data_len);
    x.d[CTL_FRAG_HDR] = 1;
    x.d[CTL_FRAG_HDR + 1135] = 1;
    CHECK(ctl_cand_add(&c, &x.f) && ctl_cand_next(&c, body, &pair) && pair == 0);
    frag(&x, CTL_EN2, 1, 5, 1, 1);
    CHECK(!ctl_cand_add(&c, &x.f));                                      /* another type */
    /* EN2: 4^8 combinations stop at 4,096 */
    ctl_cand_init(&c, CTL_EN2);
    n = 0;
    for (uint8_t v = 0; v < 4; v++) for (unsigned i = 0; i < 8; i++) {
        cand_put(&c, i, v, true);
        while (ctl_cand_next(&c, body, &pair)) n++;
    }
    CHECK(n == 4096);
}

/* ================================================= replay records (7.3, 10.4, 14.5) ================================================= */

static uint8_t g_file[CTL_REPLAY_FILE];
static int g_writes, g_fail_at;                                          /* the write with this number fails; 0: none; -1: all */
static int file_write(void *arg, size_t off, const uint8_t rec[CTL_REPLAY_REC]) {
    (void)arg;
    if (g_fail_at == -1 || ++g_writes == g_fail_at) return CTL_ERR;
    memcpy(g_file + off, rec, CTL_REPLAY_REC);
    return CTL_OK;
}

static void replay_records(void) {
    static ctl_replay_t r;
    ctl_now_t now = { 100 * CTL_SEC, 1700000000 * CTL_SEC };
    uint8_t loc[3][16], rec[64];
    int idx[3];
    const uint8_t *l;
    uint64_t ts, seq;
    t_fill(loc, sizeof(loc));
    CHECK(ctl_replay_rec_put(W.c, rec, loc[0], 0x0102030405060708ULL, 9) == CTL_OK && memcmp(rec, loc[0], 16) == 0 && rec[16] == 1 && rec[31] == 9 && ctl_is_zero(rec + 32, 16));
    CHECK(ctl_replay_rec_get(W.c, rec, &l, &ts, &seq) && ts == 0x0102030405060708ULL && seq == 9);
    for (int i = 0; i < 64; i++) {
        rec[i] ^= 1;
        CHECK(!ctl_replay_rec_get(W.c, rec, &l, &ts, &seq));
        rec[i] ^= 1;
    }
    memset(g_file, 0, sizeof(g_file));
    ctl_replay_init(&r, W.c, now, file_write, NULL);
    for (int i = 0; i < 3; i++) CHECK(ctl_replay_create(&r, loc[i]) == i);
    CHECK(g_writes == 6 && memcmp(g_file, loc[0], 16) == 0 && memcmp(g_file + CTL_REPLAY_AREA, loc[0], 16) == 0);
    /* S4 */
    CHECK(ctl_replay_ok(&r, 0, now.wall, now) && ctl_replay_ok(&r, 0, now.wall + CTL_CLOCK_WINDOW, now) && ctl_replay_ok(&r, 0, now.wall - CTL_CLOCK_WINDOW, now)
          && !ctl_replay_ok(&r, 0, now.wall + CTL_CLOCK_WINDOW + 1, now) && !ctl_replay_ok(&r, 0, now.wall - CTL_CLOCK_WINDOW - 1, now));
    ctl_replay_note(&r, 0, now.wall);
    ctl_replay_note(&r, 0, now.wall - 5);
    CHECK(!ctl_replay_ok(&r, 0, now.wall, now) && ctl_replay_ok(&r, 0, now.wall + 1, now));
    /* updates alternate between the areas */
    uint8_t a[64], b[64];
    memcpy(a, g_file, 64);
    memcpy(b, g_file + CTL_REPLAY_AREA, 64);
    CHECK(ctl_replay_persist(&r, 0) == CTL_OK);
    const bool first_a = memcmp(a, g_file, 64) != 0;
    CHECK(first_a != (memcmp(b, g_file + CTL_REPLAY_AREA, 64) != 0));
    /* a failed write is repeated in the same area: the good copy is never touched while the other is in doubt */
    memcpy(a, g_file + (first_a ? 0 : CTL_REPLAY_AREA), 64);
    g_fail_at = -1;
    CHECK(ctl_replay_persist(&r, 0) == CTL_ERR_IO && ctl_replay_persist(&r, 0) == CTL_ERR_IO && ctl_replay_persist(&r, 0) == CTL_ERR_IO && r.write_errors == 3);      /* (an odd number: after two, a wrong change of the area would be undone) */
    g_fail_at = 0;
    ctl_replay_note(&r, 0, now.wall + 77);
    CHECK(ctl_replay_persist(&r, 0) == CTL_OK && memcmp(a, g_file + (first_a ? 0 : CTL_REPLAY_AREA), 64) == 0);
    /* restart: both copies valid */
    ctl_replay_init(&r, W.c, now, file_write, NULL);
    CHECK(ctl_replay_load(&r, g_file, sizeof(g_file), (const uint8_t (*)[16])loc, 3, now, idx) == 0 && r.rec[idx[0]].last_ts == now.wall + 77);
    CHECK(!ctl_replay_ok(&r, idx[0], now.wall + 77, now) && ctl_replay_ok(&r, idx[0], now.wall + 78, now) && ctl_replay_ok(&r, idx[1], now.wall, now));

    /* a torn copy, old or new: recovery */
    for (int area = 0; area < 2; area++) {
        uint8_t save[64];
        uint8_t *p = g_file + area * CTL_REPLAY_AREA;
        memcpy(save, p, 64);
        p[20] ^= 1;
        ctl_replay_init(&r, W.c, now, file_write, NULL);
        CHECK(ctl_replay_load(&r, g_file, sizeof(g_file), (const uint8_t (*)[16])loc, 3, now, idx) == 1);
        CHECK(r.rec[idx[0]].last_ts == now.wall + CTL_CLOCK_WINDOW && !r.rec[idx[1]].recover_until);
        ctl_now_t n = now;
        for (int s = 0; s < 249; s++) {
            n.mono += CTL_SEC;
            n.wall += CTL_SEC;
            CHECK(ctl_replay_tick(&r, n) == CTL_CLOCK_STEADY && !ctl_replay_ok(&r, idx[0], n.wall + 100, n) && ctl_replay_ok(&r, idx[1], n.wall, n));
        }
        CHECK(ctl_replay_out_until(&r, idx[0], n) == n.wall + CTL_SEC && ctl_replay_out_until(&r, idx[1], n) == 0);
        CHECK(memcmp(p, save, 64) != 0);                                 /* until the end of the wait the file stays as it is */
        n.mono += CTL_SEC;
        n.wall += CTL_SEC;
        g_fail_at = -1;
        ctl_replay_tick(&r, n);
        CHECK(!ctl_replay_ok(&r, idx[0], n.wall + 100, n));              /* the record cannot be written: no answer */
        g_fail_at = 0;
        n.mono += CTL_SEC;
        n.wall += CTL_SEC;
        ctl_replay_tick(&r, n);
        CHECK(ctl_replay_ok(&r, idx[0], n.wall, n));
        ctl_replay_init(&r, W.c, n, file_write, NULL);
        CHECK(ctl_replay_load(&r, g_file, sizeof(g_file), (const uint8_t (*)[16])loc, 3, n, idx) == 0);
        now = n;
    }
    /* a late step of the clock starts the wait again (7.3 step 3) */
    g_file[21] ^= 1;
    ctl_replay_init(&r, W.c, now, file_write, NULL);
    CHECK(ctl_replay_load(&r, g_file, sizeof(g_file), (const uint8_t (*)[16])loc, 3, now, idx) == 1);
    ctl_now_t n = { now.mono + 200 * CTL_SEC, now.wall + 1000 * CTL_SEC };
    CHECK(ctl_replay_tick(&r, n) == CTL_CLOCK_AHEAD && r.rec[idx[0]].last_ts == n.wall + CTL_CLOCK_WINDOW);
    n.mono += 249 * CTL_SEC;
    n.wall += 249 * CTL_SEC;
    CHECK(ctl_replay_tick(&r, n) == CTL_CLOCK_STEADY && !ctl_replay_ok(&r, idx[0], n.wall + 1, n));
    n.mono += CTL_SEC;
    n.wall += CTL_SEC;
    ctl_replay_tick(&r, n);
    CHECK(ctl_replay_ok(&r, idx[0], n.wall + 1, n));
    n.wall -= 10 * CTL_SEC;
    CHECK(ctl_replay_tick(&r, n) == CTL_CLOCK_BEHIND && ctl_replay_tick(&r, n) == CTL_CLOCK_STEADY);
    n.wall += 5 * CTL_SEC;
    CHECK(ctl_replay_tick(&r, n) == CTL_CLOCK_STEADY);                   /* 5 s are allowed */
    /* no file, a short file, an unknown locator */
    ctl_replay_init(&r, W.c, n, file_write, NULL);
    CHECK(ctl_replay_load(&r, NULL, 0, (const uint8_t (*)[16])loc, 3, n, idx) == 3 && idx[0] != idx[1] && idx[1] != idx[2]);
    ctl_replay_init(&r, W.c, n, file_write, NULL);
    CHECK(ctl_replay_load(&r, g_file, CTL_REPLAY_AREA + 64, (const uint8_t (*)[16])loc, 3, n, idx) == 2);
    /* the table holds 512 */
    ctl_replay_init(&r, W.c, n, file_write, NULL);
    uint8_t x[16] = { 0 };
    for (unsigned i = 0; i < 512; i++) {
        ctl_put32(x, i + 1);
        CHECK(ctl_replay_create(&r, x) == (int)i);
    }
    CHECK(ctl_replay_create(&r, x) == CTL_ERR_LIMIT);
    ctl_replay_release(&r, 100);
    g_writes = 0;
    g_fail_at = 2;                                                       /* the second copy fails: the record is not used */
    CHECK(ctl_replay_create(&r, x) == CTL_ERR_IO && !r.rec[100].used);
    g_fail_at = 0;
    CHECK(ctl_replay_create(&r, x) == 100);
}

/* until when a peer is out because the clock was ahead (10.4) */
static void out_until(void) {
    static ctl_replay_t r;
    ctl_now_t now = { 100 * CTL_SEC, 1700000000 * CTL_SEC };
    const uint8_t loc[16] = { 1 };
    ctl_replay_init(&r, W.c, now, file_write, NULL);
    CHECK(ctl_replay_create(&r, loc) == 0 && ctl_replay_out_until(&r, 0, now) == 0);
    ctl_replay_note(&r, 0, now.wall + CTL_CLOCK_WINDOW);                 /* the peer's clock is a little fast: it goes on from its own last timestamp */
    CHECK(ctl_replay_out_until(&r, 0, now) == 0 && ctl_replay_ok(&r, 0, now.wall + CTL_CLOCK_WINDOW + 1, (ctl_now_t){ now.mono + 1, now.wall + 1 }));
    const uint64_t old = now.wall + 1000 * CTL_SEC;
    ctl_replay_note(&r, 0, old);
    CHECK(ctl_replay_out_until(&r, 0, now) == old && !ctl_replay_ok(&r, 0, now.wall, now));
    now.mono += 1000 * CTL_SEC;
    now.wall += 1000 * CTL_SEC;
    CHECK(ctl_replay_out_until(&r, 0, now) == 0 && !ctl_replay_ok(&r, 0, old, now) && ctl_replay_ok(&r, 0, old + 1, now));
    /* a recovery, and a last timestamp that is further ahead than its end */
    r.rec[0].recover_until = now.mono + 250 * CTL_SEC;
    CHECK(ctl_replay_out_until(&r, 0, now) == now.wall + 250 * CTL_SEC);
    ctl_replay_note(&r, 0, now.wall + 251 * CTL_SEC);
    CHECK(ctl_replay_out_until(&r, 0, now) == now.wall + 251 * CTL_SEC);
}

/* ================================================= handshake (7) ================================================= */

static uint64_t drops(int why) { return W.r->drops[why]; }

/* the first bytes of a handshake as six datagrams, not delivered */
static void hs1_take(w_client_t *k, w_dgram_t out[8]) {
    uint64_t ahead;
    CHECK(W.qn == 0 && ctl_init_tick(&k->in, W.now, &ahead) == CTL_OK && W.qn == ctl_frag_count(k->in.enroll ? CTL_EN1 : CTL_HS1));
    for (unsigned i = 0; W.qn; i++) {
        out[i] = W.q[W.qh];
        W.qh = (W.qh + 1) % W_QUEUE;
        W.qn--;
    }
}

static void give(const w_dgram_t *g) { ctl_resp_datagram(W.r, W.now, &g->src, &g->dst, g->d, g->len); }

/* signs a changed datagram again, as somebody who knows both public keys can (A2) */
static void retag(w_dgram_t *g, const uint8_t ftk[CTL_HASH_LEN]) { CHECK(ctl_tag_put(W.c, ftk, g->d, g->len - CTL_TAG_LEN) == CTL_OK); }

static void hs_success(void) {
    w_begin();
    w_client_t *k = w_peer(0, "webadmin1", CTL_R_READ | CTL_R_RELOAD_ZONE);
    const unsigned writes = W.replay_writes;
    CHECK(ctl_init_deadline(&k->in) == 0 && w_handshake(k) && W.r->handshakes == 1 && W.replay_writes == writes + 1);
    CHECK(ctl_init_deadline(&k->in) == UINT64_MAX && k->in.att[0] == NULL && ctl_is_zero((uint8_t *)&k->in.traffic, sizeof(k->in.traffic)));
    CHECK(k->last_sent == W.now.wall && ctl_sesstab_count(&W.r->sess, -1, CTL_S_CONFIRMED) == 1);
    const ctl_session_t *s = ctl_sesstab_find(&W.r->sess, k->s.peer_index);
    CHECK(s && memcmp(s->exp, k->s.exp, 48) == 0 && memcmp(s->tx_key, k->s.rx_key, 32) == 0 && memcmp(s->tx_key, s->rx_key, 32) != 0);
    CHECK(W.r->loc[s->locator].budget.good.family == 4);
    CHECK(w_call(k, CTL_OP_HELLO, NULL, 0) == CTL_ST_OK);
    ctl_tlv_t t;
    CHECK(ctl_tlv_check(k->body, k->body_len) == CTL_OK && ctl_tlv_find(k->body, k->body_len, CTL_T_INSTANCE_ID, &t) && memcmp(t.val, W.r->rpc.instance, 16) == 0);
    CHECK(!ctl_tlv_find(k->body, k->body_len, CTL_T_NEW_PUBKEY, &t));
    size_t off = 0;
    bool rights = false;
    while (ctl_tlv_next(k->body, k->body_len, &off, &t) == 1) {
        if (t.tag != CTL_T_NAMED_TEXT) continue;
        const uint8_t *n, *v;
        size_t nl, vl;
        ctl_tlv_named(&t, &n, &nl, &v, &vl);
        if (nl == 6 && memcmp(n, "rights", 6) == 0) rights = vl == 16 && memcmp(v, "read,reload-zone", 16) == 0;
    }
    CHECK(rights);
    CHECK(w_call(k, CTL_OP_STATUS, NULL, 0) == CTL_ST_OK && W.execs == 1);
    CHECK(w_call(k, CTL_OP_RELOAD, NULL, 0) == CTL_ST_DENIED && W.execs == 1);
    W.r->ceiling = CTL_R_READ;                                           /* 12.4 */
    uint8_t z[40];
    size_t o = 0;
    ctl_tlv_put(z, sizeof(z), &o, CTL_T_ZONE, "example.test", 12);
    CHECK(w_call(k, CTL_OP_RELOAD_ZONE, z, o) == CTL_ST_DENIED);
    W.r->ceiling = CTL_R_ALL;
    CHECK(w_call(k, CTL_OP_RELOAD_ZONE, z, o) == CTL_ST_OK && k->body_len == 18);
    /* a new handshake (rekey) leaves the old session alone until it is confirmed */
    w_client_t *old = &W.cl[5];
    old->used = old->up = true;
    old->s = k->s;
    old->addr = k->addr;
    k->up = false;
    W.cl[5].addr.port = 1;                                               /* only for the test's delivery */
    w_connect_with(k, &k->key, W.r->server[0].pk, W.disk.peer[0].locator[0]);
    w_advance(1000);
    CHECK(w_handshake(k) && ctl_sesstab_count(&W.r->sess, 0, CTL_S_CONFIRMED) == 2);
    w_end();
    CHECK(ctl_resp_new(&W.r, W.c, &W_CB, "bad name", (const uint8_t[32]){ 1 }, NULL, 1, 1, W.now) != CTL_OK && W.r == NULL);
    ctl_resp_free(NULL);
}

static int g_lose_every;
static bool lose_some(const w_dgram_t *g) { (void)g; return t_rand() % 100 < (unsigned)g_lose_every; }
static bool lose_to_client(const w_dgram_t *g) { return !g->to_server; }
static unsigned g_only;
static bool lose_one(const w_dgram_t *g) { return g->to_server && g->d[0] == CTL_HS1 && g_only && g->d[3] == g_only - 1 && ((g_only = 0), true); }

static void hs_loss_and_resend(void) {
    w_begin();
    w_client_t *k = w_peer(0, "a", CTL_R_READ);
    uint64_t ahead;
    /* a lost fragment comes with the resend after 1 s, byte for byte */
    g_only = 3;
    W.lose = lose_one;
    static uint8_t first[8][CTL_DGRAM_MAX];
    CHECK(ctl_init_tick(&k->in, W.now, &ahead) == CTL_OK && ctl_init_deadline(&k->in) == W.now.mono + CTL_SEC);
    memcpy(first, k->in.att[0]->dgram, sizeof(first));
    while (w_deliver()) {}
    CHECK(!k->up && ctl_reasm_used(&W.r->reasm, NULL) == 1);
    w_advance(CTL_SEC - 1);
    CHECK(ctl_init_tick(&k->in, W.now, &ahead) == CTL_OK && W.qn == 0);
    w_advance(1);
    CHECK(ctl_init_tick(&k->in, W.now, &ahead) == CTL_OK && W.qn == 6);
    for (unsigned i = 0; i < 6; i++) CHECK(memcmp(W.q[(W.qh + i) % W_QUEUE].d, first[i], 1200) == 0);
    while (w_deliver()) {}
    CHECK(k->up && k->in.rtt == 0);                                      /* resent, so there is no sample of the round trip */
    /* HS2 is lost: the resend is a replay and gets silence, the next attempt works */
    w_connect_with(k, &k->key, W.r->server[0].pk, W.disk.peer[0].locator[0]);
    W.lose = lose_to_client;
    const uint64_t t0 = W.now.mono;
    const uint64_t hs = W.r->handshakes, late0 = drops(CTL_D_TIME);
    CHECK(!w_handshake(k) && W.r->handshakes == hs + 1);
    w_advance(CTL_SEC);
    CHECK(!w_handshake(k) && W.r->handshakes == hs + 1 && drops(CTL_D_TIME) == late0 + 6);
    CHECK(ctl_init_deadline(&k->in) == t0 + 3 * CTL_SEC);
    W.now.mono = t0 + 3 * CTL_SEC;
    W.now.wall += 2 * CTL_SEC;
    W.lose = NULL;
    CHECK(w_handshake(k) && k->in.attempts == 2);
    /* an answer to the attempt before the last one is accepted */
    w_connect_with(k, &k->key, W.r->server[0].pk, W.disk.peer[0].locator[0]);
    CHECK(ctl_init_tick(&k->in, W.now, &ahead) == CTL_OK);
    while (W.qn && W.q[W.qh].to_server) w_deliver();                     /* HS2 is on its way */
    static w_dgram_t late[6];
    for (unsigned i = 0; i < 6; i++) late[i] = W.q[(W.qh + i) % W_QUEUE];
    W.qn = 0;
    w_advance(3 * CTL_SEC);
    CHECK(ctl_init_tick(&k->in, W.now, &ahead) == CTL_OK && k->in.att[1]);
    W.qn = 0;
    int done = 0;
    for (unsigned i = 0; i < 6; i++) done += ctl_init_datagram(&k->in, W.now, &W.server, late[5 - i].d, late[5 - i].len);
    CHECK(done == 1 && k->in.done && k->in.dropped == 0 && k->in.hs2_bad == 0);
    CHECK(ctl_init_datagram(&k->in, W.now, &W.server, late[0].d, late[0].len) == 0);
    /* waits of 3, 6, 12, 12 s */
    w_connect_with(k, &k->key, W.r->server[0].pk, W.disk.peer[0].locator[0]);
    W.lose = lose_to_client;
    static const unsigned WAIT[] = { 3, 6, 12, 12 };
    for (int i = 0; i < 4; i++) {
        CHECK(ctl_init_tick(&k->in, W.now, &ahead) == CTL_OK && k->in.attempts == (unsigned)i + 1 && k->in.next_attempt == W.now.mono + WAIT[i] * CTL_SEC);
        W.qn = 0;
        w_advance(WAIT[i] * CTL_SEC);
    }
    /* random loss: sooner or later it works */
    for (g_lose_every = 5; g_lose_every <= 20; g_lose_every += 5) {
        w_connect_with(k, &k->key, W.r->server[0].pk, W.disk.peer[0].locator[0]);
        W.lose = lose_some;
        for (int i = 0; i < 2000 && !k->up; i++) {
            CHECK(ctl_init_tick(&k->in, W.now, &ahead) == CTL_OK);
            while (w_deliver()) {}
            w_advance(100 * CTL_MSEC);
        }
        CHECK(k->up);
        w_advance(10 * CTL_SEC);
    }
    w_end();
}

static void hs_initiator_clock(void) {
    w_begin();
    w_client_t *k = w_peer(0, "a", CTL_R_READ);
    uint64_t ahead = 0;
    k->in.last_sent = W.now.wall + 50 * CTL_SEC;                         /* the clock was ahead by less than W */
    CHECK(w_handshake(k) && k->last_sent == W.now.wall + 50 * CTL_SEC + 1);
    w_connect_with(k, &k->key, W.r->server[0].pk, W.disk.peer[0].locator[0]);
    k->in.last_sent = W.now.wall + CTL_CLOCK_WINDOW;
    CHECK(ctl_init_tick(&k->in, W.now, &ahead) == CTL_ERR_LIMIT && ahead == CTL_CLOCK_WINDOW + 1 && W.qn == 0);
    k->in.last_sent = 0;
    k->store_fails = true;                                               /* last_sent is durable before anything leaves */
    CHECK(ctl_init_tick(&k->in, W.now, &ahead) == CTL_ERR_IO && W.qn == 0);
    k->store_fails = false;
    if (t_fake_pq) for (unsigned i = 1; i <= 2; i++) {                   /* no key, no signature: nothing is sent */
        t_crypto_fails = i;
        CHECK(ctl_init_tick(&k->in, W.now, &ahead) != CTL_OK && W.qn == 0);
        t_crypto_fails = 0;
    }
    CHECK(ctl_init_session(&k->in, &k->s, W.now, 1) == CTL_ERR);
    w_end();
}

/* every check of 7.2 drops, counts and stays silent */
static void hs_order_of_checks(void) {
    static w_dgram_t g[8], x;
    w_begin();
    w_client_t *k = w_peer(0, "a", CTL_R_READ);
    ctl_loc_t *l = &W.r->loc[0];
    const uint64_t sent = W.to_client;
#define DROPPED(why, act) do { const uint64_t n_ = drops(why); act; CHECK(drops(why) == n_ + 1 && W.to_client == sent); } while (0)
    hs1_take(k, g);
    for (size_t n = 0; n < 1200; n += 100) DROPPED(CTL_D_FORMAT, ctl_resp_datagram(W.r, W.now, &g[0].src, &g[0].dst, g[0].d, n));                        /* S1 */
    x = g[0];
    x.d[0] = CTL_HS2;
    DROPPED(CTL_D_FORMAT, give(&x));
    x = g[0];
    x.d[16] ^= 1;
    DROPPED(CTL_D_LOCATOR, give(&x));                                    /* S2 */
    x = g[0];
    x.d[0] = CTL_EN1;
    x.d[4] = 8;
    ctl_put16(x.d + 6, CTL_EN1_LEN);
    DROPPED(CTL_D_LOCATOR, give(&x));                                    /* no window is open */
    W.refuse_all = true;
    DROPPED(CTL_D_ADDRESS, give(&g[0]));                                 /* S3 */
    W.refuse_all = false;
    const ctl_now_t now = W.now;
    l->budget.tag.level = 0;
    const uint64_t tag_used = W.r->budget.tag_shared_used;
    for (int d = -1; d <= 1; d += 2) {                                   /* S4 */
        x = g[0];
        ctl_put64(x.d + 8, now.wall + (uint64_t)(d * (int64_t)(CTL_CLOCK_WINDOW + 1)));
        retag(&x, l->ftk.i2r);
        DROPPED(CTL_D_TIME, give(&x));
    }
    CHECK(W.r->budget.tag_shared_used == tag_used && W.logs[CTL_LOG_WARNING] == 1 && strstr(W.last_log, "peer a: handshake refused, its clock seems to differ by 120 s"));
    ctl_bucket_fill(&l->budget.tag, (ctl_rate_t){ 4, CTL_SEC, 12 }, now.mono);
    x = g[0];
    x.d[1199] ^= 1;
    DROPPED(CTL_D_TAG, give(&x));                                        /* S5 */
    x = g[0];
    x.d[600] ^= 1;
    DROPPED(CTL_D_TAG, give(&x));
    CHECK(ctl_reasm_used(&W.r->reasm, NULL) == 0);
    give(&g[0]);
    x = g[1];                                                            /* S6: another timestamp for the same slot */
    ctl_put64(x.d + 8, now.wall + 1);
    retag(&x, l->ftk.i2r);
    DROPPED(CTL_D_SLOT, give(&x));
    ctl_bucket_fill(&l->budget.tag, (ctl_rate_t){ 4, CTL_SEC, 12 }, now.mono);
    ctl_reasm_drop(&W.r->reasm, l->locator, UINT64_MAX);
    const unsigned ver0 = t_verifies;
    x = g[5];                                                            /* S7: padding */
    x.d[1183] = 1;
    retag(&x, l->ftk.i2r);
    for (int i = 0; i < 5; i++) give(&g[i]);
    DROPPED(CTL_D_BODY, give(&x));
    ctl_bucket_fill(&l->budget.tag, (ctl_rate_t){ 4, CTL_SEC, 12 }, now.mono);
    x = g[1];                                                            /* S7: params (receiver_index 0) */
    memset(x.d + 48 + 1665 - 1136, 0, 4);
    retag(&x, l->ftk.i2r);
    for (int i = 0; i < 6; i++) if (i != 1) give(&g[i]);
    DROPPED(CTL_D_BODY, give(&x));
    CHECK(t_verifies == ver0);
    ctl_bucket_fill(&l->budget.tag, (ctl_rate_t){ 4, CTL_SEC, 12 }, now.mono);
    x = g[3];                                                            /* S9: a changed signature */
    x.d[700] ^= 1;
    retag(&x, l->ftk.i2r);
    for (int i = 0; i < 6; i++) if (i != 3) give(&g[i]);
    DROPPED(CTL_D_SIGNATURE, give(&x));
    CHECK(t_verifies == ver0 + 1 && l->replay >= 0 && W.r->replay.rec[l->replay].last_ts == 0);          /* the timestamp of a false HS1 counts for nothing */
    ctl_bucket_fill(&l->budget.tag, (ctl_rate_t){ 4, CTL_SEC, 12 }, now.mono);
    const ctl_loc_budget_t save = l->budget;
    l->budget.ver.level = l->budget.ver_cap.level = 0;                   /* S8 */
    for (int i = 0; i < 5; i++) give(&g[i]);
    unsigned warnings = W.logs[CTL_LOG_WARNING];
    DROPPED(CTL_D_VERIFY_BUDGET, give(&g[5]));
    CHECK(t_verifies == ver0 + 1 && W.logs[CTL_LOG_WARNING] == warnings + 1 && strncmp(W.last_log, "peer a: more handshakes come than its budget allows", 51) == 0);
    for (int m = 0; m < 2; m++) {                                        /* again: not said, and after a minute it is */
        if (m) W.r->verify_logged -= 60 * CTL_SEC;
        ctl_bucket_fill(&l->budget.tag, (ctl_rate_t){ 4, CTL_SEC, 12 }, W.now.mono);
        for (int i = 0; i < 6; i++) give(&g[i]);
        CHECK(drops(CTL_D_VERIFY_BUDGET) >= 2 + (uint64_t)m && W.logs[CTL_LOG_WARNING] == warnings + 1 + (unsigned)m);
    }
    l->budget = save;
    l->budget.tag.level = l->budget.tag_cap.level = 0;                   /* S5: no tag budget */
    DROPPED(CTL_D_BUDGET, give(&g[0]));
    l->budget = save;
    /* the genuine one still works after all this, exactly once */
    for (int i = 0; i < 6; i++) give(&g[i]);
    CHECK(W.to_client == sent + 6 && W.r->handshakes == 1);
    ctl_bucket_fill(&l->budget.tag, (ctl_rate_t){ 4, CTL_SEC, 12 }, now.mono);
    const uint64_t n = drops(CTL_D_TIME);
    for (int i = 0; i < 6; i++) give(&g[i]);
    CHECK(drops(CTL_D_TIME) == n + 6 && W.to_client == sent + 6);
    w_end();
}

/* no place in the table of sessions: no answer, and one WARNING per minute */
static void session_table_full(void) {
    static w_dgram_t g[8];
    w_begin();
    w_client_t *k = w_peer(0, "a", CTL_R_READ);
    static ctl_session_t other;
    other.peer = 5;
    other.state = CTL_S_CONFIRMED;
    const unsigned warnings = W.logs[CTL_LOG_WARNING];
    for (int i = 0; i < 3; i++) {
        w_connect_with(k, &k->key, W.r->server[0].pk, W.disk.peer[0].locator[0]);
        w_advance(i == 2 ? 60 * CTL_SEC : 5 * CTL_SEC);
        hs1_take(k, g);
        const uint64_t before = W.to_client;
        for (int j = 0; j < CTL_SESSIONS; j++) W.r->sess.s[j] = &other;
        for (int j = 0; j < 6; j++) give(&g[j]);
        for (int j = 0; j < CTL_SESSIONS; j++) W.r->sess.s[j] = NULL;
        CHECK(drops(CTL_D_LIMIT) == (uint64_t)i + 1 && W.to_client == before && W.r->sess.full == (uint64_t)i + 1);
        CHECK(W.logs[CTL_LOG_WARNING] == warnings + (i == 2 ? 2 : 1) && strstr(W.last_log, "session table is full"));
    }
    w_end();
}

/* S10 to S15 */
static void hs_after_the_signature(void) {
    static w_dgram_t g[8];
    w_begin();
    w_client_t *k = w_peer(0, "a", CTL_R_READ);
    /* the replay record cannot be written: no answer, no session, one ERROR per minute, and the timestamp stays used (S14) */
    W.replay_fail = -1;
    for (int i = 0; i < 3; i++) {
        w_connect_with(k, &k->key, W.r->server[0].pk, W.disk.peer[0].locator[0]);
        w_advance(CTL_SEC);
        CHECK(!w_handshake(k));
    }
    CHECK(drops(CTL_D_STORAGE) == 3 && W.logs[CTL_LOG_ERROR] == 1 && W.to_client == 0 && ctl_sesstab_count(&W.r->sess, -1, 0) == 0);
    W.replay_fail = 0;
    w_advance(60 * CTL_SEC);
    w_connect_with(k, &k->key, W.r->server[0].pk, W.disk.peer[0].locator[0]);
    CHECK(w_handshake(k));
    /* a share off the curve, signed by the peer itself: S11 */
    w_connect_with(k, &k->key, W.r->server[0].pk, W.disk.peer[0].locator[0]);
    w_advance(20 * CTL_SEC);
    hs1_take(k, g);
    ctl_attempt_t *a = k->in.att[0];
    static uint8_t body[CTL_BODY_MAX];
    uint8_t hdr[CTL_HDR_LEN];
    memset(body, 0, sizeof(body));
    for (int bad = 0; bad < 2; bad++) {
        const uint64_t ts = a->ts + 1 + (uint64_t)bad;
        ctl_hdr(hdr, CTL_HS1, ts, k->in.locator, a->hs_id);
        memcpy(body, a->eph.ek, CTL_EK_LEN);
        memcpy(body + CTL_OFF_X, a->eph.x, CTL_X_LEN);
        if (bad) memset(body, 0xff, 3);                                  /* ek_I with coefficients above the modulus */
        else body[CTL_OFF_X] = 0x06;
        ctl_params_put(body + CTL_OFF_REST, &a->params);
        CHECK(ctl_th1(W.c, hdr, k->key.h, W.r->server[0].h, body, a->th1) == CTL_OK && ctl_sign(W.c, &k->key, a->th1, CTL_CTX_HS1, body + CTL_HS1_OFF_SIG) == CTL_OK);
        const uint64_t before = W.to_client;
        for (unsigned i = 0; i < 6; i++) {
            const size_t n = ctl_frag_put(g[i].d, CTL_HS1, i, ts, k->in.locator, a->hs_id, body);
            CHECK(ctl_tag_put(W.c, W.r->loc[0].ftk.i2r, g[i].d, n) == CTL_OK);
            give(&g[i]);
        }
        CHECK(drops(CTL_D_SHARE) == (uint64_t)bad + 1 && W.to_client == before);
        w_advance(5 * CTL_SEC);
    }
    /* 4 handshakes at once for a peer, then 1 per second */
    w_advance(20 * CTL_SEC);
    unsigned ok = 0;
    for (int i = 0; i < 8; i++) {
        w_connect_with(k, &k->key, W.r->server[0].pk, W.disk.peer[0].locator[0]);
        ctl_loc_budget_init(&W.r->loc[0].budget, W.now.mono);
        w_advance(1000);
        ok += w_handshake(k);
    }
    CHECK(ok == 4 && drops(CTL_D_LIMIT) == 4 && ctl_sesstab_count(&W.r->sess, 0, CTL_S_CONFIRMED) == 4);
    /* UNCONFIRMED: at most 2, no DATA from the responder, gone after 10 s */
    w_stop();
    CHECK(w_start() == 0);                                               /* the confirmed ones send keep-alives */
    W.lose = lose_to_client;
    for (int i = 0; i < 4; i++) {
        w_connect_with(k, &k->key, W.r->server[0].pk, W.disk.peer[0].locator[0]);
        w_advance(2 * CTL_SEC);
        w_handshake(k);
        CHECK(ctl_sesstab_count(&W.r->sess, 0, CTL_S_UNCONFIRMED) == (i ? 2u : 1u));
    }
    const uint64_t sent = W.to_client;
    for (int i = 0; i < 9; i++) {
        ctl_resp_tick(W.r, W.now);
        w_advance(CTL_SEC);
    }
    ctl_resp_tick(W.r, W.now);
    w_advance(CTL_SEC);
    ctl_resp_tick(W.r, W.now);
    CHECK(W.to_client == sent && ctl_sesstab_count(&W.r->sess, 0, CTL_S_UNCONFIRMED) == 0);
    w_end();
}

/* 7.1: what somebody with both public keys, who sees HS1, can do to the answer */
static void hs_forged_answers(void) {
    static w_dgram_t g[8], h[8], f;
    for (int round = 0; round < 4; round++) {
        w_begin();
        w_client_t *k = w_peer(0, "a", CTL_R_READ);
        const uint8_t *ftk = k->in.ftk.r2i;
        hs1_take(k, g);
        for (int i = 0; i < 6; i++) give(&g[i]);
        CHECK(W.qn == 6);
        for (unsigned i = 0; i < 6; i++) h[i] = W.q[(W.qh + i) % W_QUEUE];
        W.qn = 0;
#define TELL(x) ctl_init_datagram(&k->in, W.now, &(x).src, (x).d, (x).len)
        /* not from the server, not tagged, not for this attempt */
        f = h[0];
        f.src.port ^= 1;
        CHECK(TELL(f) == 0 && k->in.dropped == 0);
        f = h[0];
        f.d[700] ^= 1;
        CHECK(TELL(f) == 0 && k->in.dropped == 1);
        f = h[0];
        f.d[33] ^= 1;
        retag(&f, ftk);
        CHECK(TELL(f) == 0 && k->in.dropped == 2);
        const unsigned v0 = t_verifies;
        if (round == 0) {                                                /* up to three forgeries per position arrive first: the session comes all the same */
            for (unsigned i = 0; i < 6; i++) for (int n = 0; n < (i == 0 || i == 3 ? 3 : 0); n++) {
                f = h[i];
                t_fill(f.d + 48, f.len - 64);
                retag(&f, ftk);
                CHECK(TELL(f) == 0);
            }
            int done = 0;
            for (unsigned i = 0; i < 6; i++) done += TELL(h[i]);
            CHECK(done == 1 && t_verifies == v0 + 1 && k->in.hs2_bad > 0);
        } else if (round == 1) {                                         /* four for one position: the attempt is lost, and only it */
            for (int n = 0; n < 4; n++) {
                f = h[2];
                t_fill(f.d + 48, f.len - 64);
                retag(&f, ftk);
                CHECK(TELL(f) == 0);
            }
            for (unsigned i = 0; i < 6; i++) CHECK(TELL(h[i]) == 0);
            CHECK(!k->in.done && k->in.att[0]);
        } else {                                                         /* a pair of its own that opens, with a false signature: one verification per pair */
            static uint8_t body[CTL_BODY_MAX], plain[CTL_E2_PLAIN_LEN];
            uint8_t hdr[CTL_HDR_LEN], kpq[32], kec[48], th2[48], prk[48], key[32], iv[12];
            ctl_attempt_t *a = k->in.att[0];
            for (int pair = 0; pair < 3; pair++) {
                EVP_PKEY *ec;
                CHECK(ctl_p384_gen(W.c, &ec, body + CTL_OFF_X) == CTL_OK && ctl_p384_derive(W.c, ec, a->eph.x, 97, kec) == CTL_OK && ctl_kem_encap(W.c, a->eph.ek, body, kpq) == CTL_OK);
                EVP_PKEY_free(ec);
                ctl_hdr(hdr, CTL_HS2, a->ts, k->in.locator, a->hs_id);
                CHECK(ctl_th2(W.c, a->th1, a->sig_i, hdr, body, th2) == CTL_OK && ctl_prk(W.c, NULL, kpq, kec, prk) == CTL_OK && ctl_sealed_key(W.c, prk, CTL_HS2, th2, key, iv) == CTL_OK);
                ctl_params_t p;
                ctl_params_default(&p, true, 77);
                ctl_params_put(plain, &p);
                if (round == 2) t_fill(plain + 32, CTL_SIG_LEN);
                else CHECK(ctl_th_next(W.c, th2, plain, 32, th2) == CTL_OK && ctl_sign(W.c, &k->key, th2, CTL_CTX_HS2, plain + 32) == CTL_OK);     /* by another key */
                CHECK(ctl_seal(W.c, key, iv, hdr, sizeof(hdr), plain, 32 + CTL_SIG_LEN, body + CTL_OFF_REST) == CTL_OK);
                f = h[0];
                for (unsigned i = 0; i < 6; i++) {
                    f.len = ctl_frag_put(f.d, CTL_HS2, i, a->ts, k->in.locator, a->hs_id, body) + 16;
                    retag(&f, ftk);
                    CHECK(TELL(f) == 0);
                }
                CHECK(t_verifies == v0 + (unsigned)pair + 1);
            }
            int done = 0;
            for (unsigned i = 0; i < 6; i++) done += TELL(h[i]);
            CHECK(done == 1 && t_verifies == v0 + 4);
        }
        w_end();
    }
}

/* 7.3: restarts, and a damaged record */
static void hs_restart(void) {
    static w_dgram_t g[8];
    w_begin();
    w_client_t *k = w_peer(0, "a", CTL_R_READ), *m = w_peer(1, "b", CTL_R_READ);
    hs1_take(k, g);
    for (int i = 0; i < 6; i++) give(&g[i]);
    CHECK(W.r->handshakes == 1);
    w_stop();
    CHECK(w_start() == 0);
    for (int i = 0; i < 6; i++) give(&g[i]);
    CHECK(W.r->handshakes == 0 && drops(CTL_D_TIME) == 6 && W.qn == 0);  /* the replay fails after the restart too */
    w_advance(1000);
    w_connect_with(k, &k->key, W.r->server[0].pk, W.disk.peer[0].locator[0]);
    CHECK(w_handshake(k));
    w_stop();
    const int rec = 0;
    W.disk.replay[rec * 64 + 5] ^= 1;
    const unsigned warnings = W.logs[CTL_LOG_WARNING];
    CHECK(w_start() == 1 && W.logs[CTL_LOG_WARNING] == warnings + 1);
    w_connect_with(m, &m->key, W.r->server[0].pk, W.disk.peer[1].locator[0]);
    CHECK(w_handshake(m));                                               /* the others are not affected */
    for (int s = 0; s < 249; s += 10) {
        w_connect_with(k, &k->key, W.r->server[0].pk, W.disk.peer[0].locator[0]);
        CHECK(!w_handshake(k));
        w_run_step(10 * CTL_SEC, CTL_SEC);
    }
    w_connect_with(k, &k->key, W.r->server[0].pk, W.disk.peer[0].locator[0]);
    CHECK(w_handshake(k));
    /* the wall clock jumps ahead: sessions are discarded (6.7) */
    CHECK(ctl_sesstab_count(&W.r->sess, -1, 0) > 0);
    W.now.wall += 6 * CTL_SEC;
    ctl_resp_tick(W.r, W.now);
    CHECK(ctl_sesstab_count(&W.r->sess, -1, 0) == 0);
    W.now.wall -= 60 * CTL_SEC;
    ctl_resp_tick(W.r, W.now);
    CHECK(strstr(W.last_log, "went back"));
    w_end();
}

/* ================================================= enrollment (9) ================================================= */

static char g_code[CTL_CODE_TEXT];

static void enroll_with(w_client_t *k) {
    ctl_init_free(&k->in);
    CHECK(ctl_init_enroll(&k->in, W.c, &k->key, g_code, "suggested") == CTL_OK);
    w_wire(k);
}

/* the client's side after an approval: connects with what it learned */
static bool connect_enrolled(w_client_t *k) {
    uint8_t loc[16], pk[CTL_PK_LEN];
    memcpy(loc, k->in.new_locator, 16);
    memcpy(pk, k->in.server.pk, CTL_PK_LEN);
    w_connect_with(k, &k->key, pk, loc);
    w_advance(1000);
    return w_handshake(k);
}

/* ENROLL_CONFIRM; the stream stays open while the server waits for root */
static uint32_t confirm(w_client_t *k) {
    uint32_t st;
    uint8_t id[16];
    t_fill(id, 16);
    CHECK(ctl_rpc_send(&k->s.conn, W.now.mono, CTL_OP_ENROLL_CONFIRM, id, 600000, NULL, 0, &st) == CTL_OK);
    w_run(50 * CTL_MSEC);
    return st;
}

static int answer_of(w_client_t *k, uint32_t st, bool *more) {
    ctl_env_t e;
    const uint8_t *b;
    uint16_t status;
    const int r = ctl_rpc_recv(&k->s.conn, st, &e, &b, &status);
    if (r != 1) return r < 0 ? -2 : -1;
    *more = e.flags & CTL_RPC_MORE;
    ctl_rpc_recv_done(&k->s.conn, st, &e);
    return status;
}

static void enroll_approved(void) {
    bool more;
    w_begin();
    w_client_t *k = w_client(0);
    CHECK(ctl_resp_enroll(W.r, W.now, "webadmin1", CTL_R_READ, 10, NULL, NULL, g_code) == CTL_OK && ctl_resp_enroll(W.r, W.now, "x", CTL_R_READ, 10, NULL, NULL, g_code) == CTL_ERR_BUSY);
    enroll_with(k);
    const unsigned rw = W.replay_writes;
    CHECK(w_handshake(k) && k->s.enroll && W.replay_writes == rw && strcmp(k->in.server_name, "ns1") == 0 && memcmp(k->in.server.h, W.r->server[0].h, 48) == 0);      /* S14 is skipped */
    CHECK(W.r->win.bound && !W.r->win.confirmed && strcmp(W.r->win.suggested, "suggested") == 0 && W.disk.npeers == 0);
    CHECK(ctl_resp_approve(W.r, W.now, "webadmin1", k->key.h) == CTL_ERR_NOT_FOUND);         /* not before ENROLL_CONFIRM */
    CHECK(w_call(k, CTL_OP_STATUS, NULL, 0) == CTL_ST_DENIED && w_call(k, CTL_OP_HELLO, NULL, 0) == CTL_ST_DENIED && w_call(k, 0x7777, NULL, 0) == CTL_ST_DENIED && W.execs == 0);
    const uint32_t st = confirm(k);
    CHECK(answer_of(k, st, &more) == CTL_ST_IN_PROGRESS && more && answer_of(k, st, &more) == -1 && W.r->win.confirmed);
    CHECK(ctl_resp_approve(W.r, W.now, "other", k->key.h) == CTL_ERR_NOT_FOUND && ctl_resp_approve(W.r, W.now, "webadmin1", W.r->server[0].h) == CTL_ERR_NOT_FOUND);
    w_run_step(60 * CTL_SEC, 100 * CTL_MSEC);                            /* the session lives through a long wait */
    W.peers_fail = 1;
    CHECK(ctl_resp_approve(W.r, W.now, "webadmin1", k->key.h) == CTL_ERR_IO && W.r->win.open && ctl_resp_find_peer(W.r, "webadmin1") < 0);
    W.replay_fail = 1;
    CHECK(ctl_resp_approve(W.r, W.now, "webadmin1", k->key.h) == CTL_ERR_IO && W.r->win.open);
    CHECK(ctl_resp_approve(W.r, W.now, "webadmin1", k->key.h) == CTL_OK && !W.r->win.open && W.disk.npeers == 1 && strstr(W.last_log, "enrolled and approved, key fingerprint"));
    w_run(50 * CTL_MSEC);
    CHECK(answer_of(k, st, &more) == CTL_ST_OK && !more);
    CHECK(w_call(k, CTL_OP_ENROLL_CONFIRM, NULL, 0) == CTL_ST_OK);       /* asked again: the same answer */
    CHECK(w_call(k, CTL_OP_STATUS, NULL, 0) == CTL_ST_DENIED);
    CHECK(connect_enrolled(k) && w_call(k, CTL_OP_STATUS, NULL, 0) == CTL_ST_OK);
    w_stop();                                                            /* and it is on the disk */
    CHECK(w_start() == 0);
    w_connect_with(k, &k->key, W.r->server[0].pk, W.disk.peer[0].locator[0]);
    w_advance(1000);
    CHECK(w_handshake(k));
    CHECK(ctl_resp_enroll(W.r, W.now, "webadmin1", CTL_R_READ, 10, NULL, NULL, g_code) == CTL_ERR);          /* the name is taken */
    CHECK(ctl_resp_enroll(W.r, W.now, "a b", CTL_R_READ, 10, NULL, NULL, g_code) == CTL_ERR && ctl_resp_enroll(W.r, W.now, "b", CTL_R_READ, 0, NULL, NULL, g_code) == CTL_ERR
          && ctl_resp_enroll(W.r, W.now, "b", CTL_R_READ, 11, NULL, NULL, g_code) == CTL_ERR && ctl_resp_enroll(W.r, W.now, "b", 0x100, 1, NULL, NULL, g_code) == CTL_ERR);
    w_end();
}

/* The requests of an enrollment session have the budget of a peer (12.4a: 50 a second, burst 100): what is above it is BUSY, and not looked at */
static void enroll_call_budget(void) {
    bool more;
    w_begin();
    w_client_t *k = w_client(0);
    CHECK(ctl_resp_enroll(W.r, W.now, "p", CTL_R_READ, 10, NULL, NULL, g_code) == CTL_OK);
    enroll_with(k);
    CHECK(w_handshake(k) && k->s.enroll);
    unsigned denied = 0, busy = 0;
    const uint64_t t0 = W.now.mono;
    for (int i = 0; i < 400; i++) {
        const uint16_t st = w_call(k, CTL_OP_STATUS, NULL, 0);
        denied += st == CTL_ST_DENIED;
        busy += st == CTL_ST_BUSY;
    }
    const uint64_t most = 100 + 50 * (W.now.mono - t0) / CTL_SEC + 1;
    CHECK(denied + busy == 400 && busy > 0 && denied >= 100 && denied <= most);
    if (denied > most) printf("  %u of 400 requests were looked at in %llu ms, at most %llu may be\n", denied, (unsigned long long)((W.now.mono - t0) / CTL_MSEC), (unsigned long long)most);
    w_run(2 * CTL_SEC);                                                  /* and the enrollment goes on when it asks at a normal pace */
    const uint32_t st = confirm(k);
    CHECK(answer_of(k, st, &more) == CTL_ST_IN_PROGRESS && more && W.r->win.confirmed);
    CHECK(ctl_resp_approve(W.r, W.now, "p", k->key.h) == CTL_OK);
    w_run(50 * CTL_MSEC);
    CHECK(answer_of(k, st, &more) == CTL_ST_OK && !more);
    w_end();
}

static void enroll_rejected(void) {
    bool more;
    static w_dgram_t g[8];
    w_begin();
    w_client_t *k = w_client(0);
    CHECK(ctl_resp_cancel(W.r, W.now) == CTL_ERR_NOT_FOUND);
    for (int how = 0; how < 3; how++) {                                  /* cancel; the end of the window by the tick, and by a datagram */
        CHECK(ctl_resp_enroll(W.r, W.now, "p", CTL_R_READ, 1, NULL, NULL, g_code) == CTL_OK);
        enroll_with(k);
        CHECK(w_handshake(k));
        const uint32_t st = confirm(k);
        CHECK(answer_of(k, st, &more) == CTL_ST_IN_PROGRESS);
        if (how == 0) CHECK(ctl_resp_cancel(W.r, W.now) == CTL_OK);
        else if (how == 1) w_run_step(61 * CTL_SEC, 100 * CTL_MSEC);
        else {
            w_run_step(59 * CTL_SEC, 100 * CTL_MSEC);
            w_advance(2 * CTL_SEC);
            ctl_resp_datagram(W.r, W.now, &k->addr, &W.server, (const uint8_t *)"x", 1);
        }
        CHECK(!W.r->win.open && ctl_resp_approve(W.r, W.now, "p", k->key.h) == CTL_ERR_NOT_FOUND);
        w_run(50 * CTL_MSEC);
        CHECK(answer_of(k, st, &more) == CTL_ST_DENIED && !more && W.disk.npeers == 0);
        CHECK(w_call(k, CTL_OP_ENROLL_CONFIRM, NULL, 0) == CTL_ST_DENIED);
        w_run_step(15 * CTL_SEC, 100 * CTL_MSEC);
        CHECK(ctl_sesstab_count(&W.r->sess, -1, 0) == 0);                /* the session goes */
        const uint64_t sent = W.to_client;
        enroll_with(k);
        CHECK(!w_handshake(k) && W.to_client == sent);                   /* EN1 is an unknown locator now */
    }
    /* a restart discards the window */
    CHECK(ctl_resp_enroll(W.r, W.now, "p", CTL_R_READ, 10, NULL, NULL, g_code) == CTL_OK);
    enroll_with(k);
    w_stop();
    w_start();
    w_advance(CTL_SEC);
    CHECK(!w_handshake(k));
    /* EN2 lost: the same key may try again, with a larger timestamp; a replay of the first EN1 gets nothing */
    CHECK(ctl_resp_enroll(W.r, W.now, "p", CTL_R_READ, 10, NULL, NULL, g_code) == CTL_OK);
    enroll_with(k);
    hs1_take(k, g);
    for (int i = 0; i < 8; i++) give(&g[i]);
    CHECK(W.qn == 8 && W.r->win.bound);
    W.qn = 0;
    w_advance(5 * CTL_SEC);
    for (int i = 0; i < 8; i++) give(&g[i]);
    CHECK(W.qn == 0);
    CHECK(w_handshake(k) && W.r->win.open);
    w_end();
}

static void enroll_two_keys(void) {
    w_begin();
    w_client_t *k = w_client(0), *thief = w_client(1);
    CHECK(ctl_resp_enroll(W.r, W.now, "p", CTL_R_READ, 10, NULL, NULL, g_code) == CTL_OK);
    enroll_with(thief);
    CHECK(w_handshake(thief));
    enroll_with(k);
    w_advance(1000);
    CHECK(!w_handshake(k) && W.to[0] == 0 && !W.r->win.open && W.logs[CTL_LOG_CRIT] == 1 && W.disk.npeers == 0);        /* 9.3 */
    CHECK(w_call(thief, CTL_OP_ENROLL_CONFIRM, NULL, 0) == CTL_ST_DENIED);
    w_end();
}

/* Whoever enrolls first with an early timestamp, or first at all, cannot hide the second use of the code (9.3): the genuine client comes later, and its
 * timestamp is not above the one that was accepted. */
static void enroll_late_second_key(void) {
    static w_dgram_t g[8];
    w_begin();
    w_client_t *k = w_client(0), *thief = w_client(1);
    CHECK(ctl_resp_enroll(W.r, W.now, "p", CTL_R_READ, 10, NULL, NULL, g_code) == CTL_OK);
    thief->last_sent = W.now.wall + 100 * CTL_SEC;
    enroll_with(thief);
    CHECK(w_handshake(thief) && W.r->win.bound && W.r->win.last_ts > W.now.wall + 99 * CTL_SEC);
    const uint64_t last = W.r->win.last_ts;
    w_run_step(10 * CTL_SEC, 100 * CTL_MSEC);
    /* the same key with a timestamp that is not new: silence, and nothing changes */
    thief->last_sent = 0;
    enroll_with(thief);
    const uint64_t sent = W.to_client, time = drops(CTL_D_TIME);
    hs1_take(thief, g);
    for (int i = 0; i < 8; i++) give(&g[i]);
    CHECK(W.to_client == sent && W.r->win.open && W.r->win.bound && W.r->win.last_ts == last && drops(CTL_D_TIME) == time + 1 && W.logs[CTL_LOG_CRIT] == 0);
    /* a late one that is not genuine: the same */
    w_run_step(10 * CTL_SEC, 100 * CTL_MSEC);
    enroll_with(k);
    hs1_take(k, g);
    const uint64_t bad = drops(CTL_D_SIGNATURE), quiet = W.to_client;
    g[4].d[500] ^= 1;
    retag(&g[4], W.r->win.keys.ftk.i2r);
    for (int i = 0; i < 8; i++) give(&g[i]);
    CHECK(W.to_client == quiet && W.r->win.open && W.r->win.last_ts == last && drops(CTL_D_SIGNATURE) == bad + 1 && W.logs[CTL_LOG_CRIT] == 0);
    /* the genuine client */
    w_run_step(10 * CTL_SEC, 100 * CTL_MSEC);
    enroll_with(k);
    CHECK(!w_handshake(k) && k->last_sent < last && W.to[0] == 0 && !W.r->win.open && W.logs[CTL_LOG_CRIT] == 1 && W.disk.npeers == 0);
    CHECK(ctl_resp_approve(W.r, W.now, "p", thief->key.h) == CTL_ERR_NOT_FOUND);
    /* one outside the window of 120 s does not come so far */
    CHECK(ctl_resp_enroll(W.r, W.now, "p", CTL_R_READ, 10, NULL, NULL, g_code) == CTL_OK);
    enroll_with(thief);
    CHECK(w_handshake(thief));
    w_run_step(10 * CTL_SEC, 100 * CTL_MSEC);
    enroll_with(k);
    hs1_take(k, g);
    w_advance(CTL_CLOCK_WINDOW + CTL_SEC);
    for (int i = 0; i < 8; i++) give(&g[i]);
    CHECK(W.r->win.open && W.logs[CTL_LOG_CRIT] == 1);
    w_end();
    /* the thief's message is answered while the genuine one is half there */
    w_begin();
    k = w_client(0);
    thief = w_client(1);
    CHECK(ctl_resp_enroll(W.r, W.now, "p", CTL_R_READ, 10, NULL, NULL, g_code) == CTL_OK);
    enroll_with(k);
    hs1_take(k, g);
    for (int i = 0; i < 5; i++) give(&g[i]);
    w_advance(1000);
    enroll_with(thief);
    CHECK(w_handshake(thief) && W.r->win.bound);
    for (int i = 5; i < 8; i++) give(&g[i]);
    CHECK(W.to[0] == 0 && !W.r->win.open && W.logs[CTL_LOG_CRIT] == 1);
    w_end();
}

static void enroll_expected(void) {
    for (int whole = 0; whole < 2; whole++) {
        w_begin();
        w_client_t *k = w_client(0), *other = w_client(1);
        CHECK(ctl_resp_enroll(W.r, W.now, "p", CTL_R_READ, 10, whole ? NULL : k->key.h, whole ? k->key.pk : NULL, g_code) == CTL_OK);
        enroll_with(k);
        CHECK(w_handshake(k));
        W.peers_fail = 1;                                                /* it cannot be stored: FAILED, and the window is closed */
        CHECK(w_call(k, CTL_OP_ENROLL_CONFIRM, NULL, 0) == CTL_ST_FAILED && !W.r->win.open && W.disk.npeers == 0 && ctl_resp_find_peer(W.r, "p") < 0);
        w_advance(20 * CTL_SEC);
        CHECK(ctl_resp_enroll(W.r, W.now, "p", CTL_R_READ, 10, whole ? NULL : k->key.h, whole ? k->key.pk : NULL, g_code) == CTL_OK);
        enroll_with(k);
        CHECK(w_handshake(k) && w_call(k, CTL_OP_ENROLL_CONFIRM, NULL, 0) == CTL_ST_OK && k->progress == 0 && W.disk.npeers == 1);
        CHECK(connect_enrolled(k));
        w_advance(20 * CTL_SEC);
        CHECK(ctl_resp_enroll(W.r, W.now, "q", CTL_R_READ, 10, whole ? NULL : W.r->server[0].h, whole ? W.r->server[0].pk : NULL, g_code) == CTL_OK);
        enroll_with(other);
        CHECK(!w_handshake(other) && W.to[1] == 0 && !W.r->win.open && W.logs[CTL_LOG_CRIT] == 1);          /* 0 bytes to a key that was not announced */
        w_end();
    }
}

static void enroll_key_rules(void) {
    static w_dgram_t g[8];
    w_begin();
    w_client_t *k = w_client(0);
    char bad[CTL_CODE_TEXT];
    CHECK(ctl_resp_enroll(W.r, W.now, "p", CTL_R_READ, 10, NULL, NULL, g_code) == CTL_OK);
    memcpy(bad, g_code, sizeof(bad));
    bad[3] = bad[3] == 'A' ? 'B' : 'A';
    CHECK(ctl_init_enroll(&k->in, W.c, &k->key, bad, "x") != CTL_OK && ctl_init_enroll(&k->in, W.c, &k->key, g_code, "bad name") != CTL_OK);
    /* self-enrollment: refused by the server, silently, and the window stays open */
    ctl_sig_free(&k->key);
    CHECK(ctl_sig_from_seed(W.c, W.disk.seed[0], &k->key) == CTL_OK);
    enroll_with(k);
    const uint64_t sent = W.to_client;
    CHECK(!w_handshake(k) && W.to_client == sent && W.r->win.open && !W.r->win.bound && drops(CTL_D_SIGNATURE) == 1);
    /* ... but root hears why nothing happens, once */
    CHECK(W.logs[CTL_LOG_NOTICE] == 1 && strstr(W.last_log, "its key is the key of this server") && strcmp(W.r->win.refused, "is the key of this server") == 0);
    /* a key that another peer has, and a revoked one */
    w_client_t *a = w_peer(1, "a", CTL_R_READ);
    enroll_with(a);
    w_advance(20 * CTL_SEC);
    CHECK(!w_handshake(a) && W.r->win.open && ctl_resp_revoke(W.r, "a") == CTL_OK && W.disk.nrevoked == 1);
    enroll_with(a);
    w_advance(20 * CTL_SEC);
    CHECK(!w_handshake(a) && W.r->win.open && W.to_client == sent && strcmp(W.r->win.refused, "was revoked") == 0);
    CHECK(W.logs[CTL_LOG_NOTICE] == 2 && strstr(W.last_log, "revoked"));      /* (the second one is the revocation) */
    /* a signature that is false says nothing about the key: anybody who has the code could name one */
    W.r->win.refused = NULL;
    ctl_sigkey_t real = a->key;
    memcpy(a->key.pk, W.r->server[0].pk, CTL_PK_LEN);
    enroll_with(a);
    w_advance(20 * CTL_SEC);
    CHECK(!w_handshake(a) && !W.r->win.refused && W.to_client == sent);
    a->key = real;
    /* damaged EN1 datagrams do not close the window: a sealed part that does not open, padding */
    k = w_client(0);
    enroll_with(k);
    w_advance(20 * CTL_SEC);
    hs1_take(k, g);
    w_dgram_t x = g[4];
    x.d[500] ^= 1;
    retag(&x, W.r->win.keys.ftk.i2r);
    for (int i = 0; i < 8; i++) give(i == 4 ? &x : &g[i]);
    CHECK(drops(CTL_D_SIGNATURE) == 5 && W.r->win.open);
    x = g[7];
    x.d[1183] ^= 1;
    retag(&x, W.r->win.keys.ftk.i2r);
    for (int i = 0; i < 8; i++) give(i == 7 ? &x : &g[i]);
    CHECK(drops(CTL_D_BODY) == 1 && W.r->win.open && W.to_client == sent);
    w_advance(20 * CTL_SEC);
    CHECK(w_handshake(k));
    /* the client refuses a server that has the client's own key, and a server that is not the one of the code */
    w_end();
    w_begin();
    k = w_client(0);
    CHECK(ctl_resp_enroll(W.r, W.now, "p", CTL_R_READ, 10, NULL, NULL, g_code) == CTL_OK);
    enroll_with(k);
    k->in.fpr_r[0] ^= 1;                                                 /* the code of another server with the same secret: e1 differs, so S9 fails */
    CHECK(!w_handshake(k) && drops(CTL_D_SIGNATURE) == 1);
    w_end();
}

/* ================================================= rotation (10.1, 10.2) ================================================= */

static uint8_t g_rot[CTL_ROTATE_TLVS];

static uint16_t rotate(w_client_t *k, const ctl_sigkey_t *old_key, const ctl_sigkey_t *new_key, uint8_t locator[16]) {
    CHECK(ctl_rotate_request(W.c, &k->s, old_key, new_key, W.r->server[0].h, g_rot) == CTL_OK);
    const uint16_t st = w_call(k, CTL_OP_KEY_ROTATE, g_rot, sizeof(g_rot));
    ctl_tlv_t t;
    if (st == CTL_ST_OK) {
        CHECK(ctl_tlv_find(k->body, k->body_len, CTL_T_NEW_LOCATOR, &t));
        memcpy(locator, t.val, 16);
    }
    return st;
}

static ctl_sigkey_t new_key(void) {
    uint8_t seed[32];
    ctl_sigkey_t k;
    t_fill(seed, 32);
    CHECK(ctl_sig_from_seed(W.c, seed, &k) == CTL_OK);
    return k;
}

/* a key belongs to one peer, also when it gets to a second place while a window waits for root */
static void enroll_key_taken(void) {
    bool more;
    uint8_t l[16];
    for (int revoked = 0; revoked < 2; revoked++) {
        w_begin();
        w_client_t *k = w_client(0);
        CHECK(ctl_resp_enroll(W.r, W.now, "p", CTL_R_READ, 10, NULL, NULL, g_code) == CTL_OK);
        enroll_with(k);
        CHECK(w_handshake(k));
        const uint32_t st = confirm(k);
        CHECK(answer_of(k, st, &more) == CTL_ST_IN_PROGRESS);
        t_fill(l, sizeof(l));
        const ctl_peer_load_t in = { .name = "q", .rights = CTL_R_ALL, .key[0] = { .state = CTL_KEY_ACTIVE, .pk = k->key.pk }, .loc[0] = { .used = true, .locator = l } };
        if (revoked) CHECK(ctl_resp_load_revoked(W.r, k->key.h) == CTL_OK);
        else CHECK(ctl_resp_load_peer(W.r, &in, W.now) >= 0);
        CHECK(ctl_resp_approve(W.r, W.now, "p", k->key.h) == CTL_ERR && !W.r->win.open && W.logs[CTL_LOG_WARNING] == 1 && ctl_resp_find_peer(W.r, "p") < 0 && W.disk.npeers == 0);
        w_run(50 * CTL_MSEC);
        CHECK(answer_of(k, st, &more) == CTL_ST_DENIED && !more);
        w_end();
    }
    w_begin();
    w_client_t *a = w_peer(0, "a", CTL_R_READ), *k = w_client(1);
    CHECK(w_handshake(a) && ctl_resp_enroll(W.r, W.now, "p", CTL_R_READ, 10, NULL, NULL, g_code) == CTL_OK);
    enroll_with(k);
    CHECK(w_handshake(k));
    confirm(k);
    CHECK(rotate(a, &a->key, &k->key, l) == CTL_ST_PRECONDITION && W.r->peer[0].state[1] == CTL_KEY_NONE && W.r->win.open);
    ctl_sigkey_t other = new_key();
    CHECK(rotate(a, &a->key, &other, l) == CTL_ST_OK);                   /* another key may */
    CHECK(ctl_resp_approve(W.r, W.now, "p", k->key.h) == CTL_OK && rotate(a, &a->key, &k->key, l) == CTL_ST_PRECONDITION);
    ctl_sig_free(&other);
    w_end();
}

static unsigned sessions_of(unsigned peer, ctl_state_t st) { return ctl_sesstab_count(&W.r->sess, (int)peer, st); }

/* a new session while transfers hold all the memory that they can get (11.5) */
static void rekey_without_credit(void) {
    static w_dgram_t g[8];
    uint8_t l[16];
    w_begin();
    w_client_t *k = w_peer(0, "a", CTL_R_READ);
    memcpy(l, W.disk.peer[0].locator[0], 16);
    CHECK(w_handshake(k));
    uint32_t taken = 0;
    while (ctl_pool_recv(&W.r->pool, 0, 4096)) taken += 4096;
    CHECK(taken == 1224 * 1024);
    for (unsigned i = 2; i < 8; i++) {                                   /* more than the 4 sessions that stay */
        w_connect_with(k, &k->key, W.r->server[0].pk, l);
        w_advance(20 * CTL_SEC);
        CHECK(w_handshake(k) && sessions_of(0, CTL_S_CONFIRMED) == (i < 4 ? i : 4));
    }
    CHECK(!ctl_pool_recv(&W.r->pool, 0, 1));
    /* no credit at all: nothing is signed, stored or replaced */
    for (int i = 0; i < 2; i++) {
        w_connect_with(k, &k->key, W.r->server[0].pk, l);
        w_advance(20 * CTL_SEC);
        hs1_take(k, g);
        for (int j = 0; j < 6; j++) give(&g[j]);
        CHECK(W.qn > 0);
        W.qn = 0;
    }
    const uint32_t had = W.r->pool.recv_peer[0];
    const unsigned writes = W.replay_writes;
    const uint64_t sent = W.to_client, lim = drops(CTL_D_LIMIT);
    ctl_session_t *u[CTL_SESSIONS];
    memcpy(u, W.r->sess.s, sizeof(u));
    CHECK(sessions_of(0, CTL_S_UNCONFIRMED) == 2);
    for (int i = 0; i < 2; i++) {
        W.r->pool.recv_peer[0] = i ? had : CTL_POOL_RECV_PEER;
        w_connect_with(k, &k->key, W.r->server[0].pk, l);
        w_advance(20 * CTL_SEC);
        hs1_take(k, g);
        for (int j = 0; j < 6; j++) give(&g[j]);
        CHECK(sessions_of(0, CTL_S_UNCONFIRMED) == 2 && (memcmp(u, W.r->sess.s, sizeof(u)) == 0) == (i == 0));
        if (i == 0) CHECK(W.to_client == sent && W.replay_writes == writes && drops(CTL_D_LIMIT) == lim + 1);
        else CHECK(W.to_client > sent && W.replay_writes == writes + 1);
        W.qn = 0;
    }
    ctl_pool_recv_free(&W.r->pool, 0, taken);
    w_end();
}

static void rotate_peer(void) {
    uint8_t l1[16], l2[16], l0[16];
    w_begin();
    w_client_t *k = w_peer(0, "a", CTL_R_READ);
    memcpy(l0, W.disk.peer[0].locator[0], 16);
    CHECK(w_handshake(k));
    ctl_sigkey_t n1 = new_key(), n2 = new_key();
    /* signatures: by the wrong old key, without the new key, for another session */
    CHECK(rotate(k, &n1, &n2, l1) == CTL_ST_BAD_REQUEST);
    CHECK(ctl_rotate_request(W.c, &k->s, &k->key, &n1, W.r->server[0].h, g_rot) == CTL_OK);
    g_rot[CTL_ROTATE_TLVS - 5] ^= 1;
    CHECK(w_call(k, CTL_OP_KEY_ROTATE, g_rot, sizeof(g_rot)) == CTL_ST_BAD_REQUEST);
    CHECK(w_call(k, CTL_OP_KEY_ROTATE, NULL, 0) == CTL_ST_BAD_REQUEST);
    CHECK(rotate(k, &k->key, &n1, l1) == CTL_ST_BUSY);                   /* 3 per minute */
    w_run_step(61 * CTL_SEC, 200 * CTL_MSEC);
    CHECK(w_call(k, CTL_OP_STATUS, NULL, 0) == CTL_ST_OK);
    CHECK(rotate(k, &k->key, &k->key, l1) == CTL_ST_PRECONDITION);       /* a key that a peer has already */
    ctl_peer_budget_init(&W.r->peer[0].budget, W.now.mono);
    for (int f = 0; f < 2; f++) {                                        /* nothing can be stored: nothing changes */
        if (f) W.peers_fail = 1;
        else W.replay_fail = 1;
        CHECK(rotate(k, &k->key, &n1, l1) == CTL_ST_FAILED && W.r->peer[0].state[1] == CTL_KEY_NONE);
    }
    ctl_peer_budget_init(&W.r->peer[0].budget, W.now.mono);
    CHECK(rotate(k, &k->key, &n1, l1) == CTL_ST_OK && W.disk.peer[0].load.key[1].state == CTL_KEY_PENDING && W.disk.peer[0].load.loc[1].used);
    /* again while one is PENDING: the old PENDING one leaves first (R2-L4), and the same key again is no error */
    CHECK(rotate(k, &k->key, &n2, l2) == CTL_ST_OK && memcmp(l1, l2, 16) != 0);
    CHECK(rotate(k, &k->key, &n2, l2) == CTL_ST_OK);
    CHECK(ctl_resp_rotate_server(W.r, false) == CTL_ERR_BUSY);           /* one side at a time (M-4) */
    /* both keys work; the first confirmed session with the new one ends the old one and its sessions, before its first answer */
    w_client_t *m = w_client(1);
    w_connect_with(m, &k->key, W.r->server[0].pk, l0);
    w_advance(2 * CTL_SEC);
    CHECK(w_handshake(m) && W.r->peer[0].state[0] == CTL_KEY_ACTIVE && W.r->peer[0].state[1] == CTL_KEY_PENDING);
    w_client_t *n = w_client(2);
    w_connect_with(n, &n1, W.r->server[0].pk, l1);
    CHECK(!w_handshake(n));                                              /* the replaced one is unknown */
    w_connect_with(n, &n2, W.r->server[0].pk, l2);
    w_advance(2 * CTL_SEC);
    CHECK(ctl_sesstab_count(&W.r->sess, 0, CTL_S_CONFIRMED) == 2);
    W.peers_fail = 1;                                                    /* the change cannot be stored: the session goes, the old key stays */
    w_handshake(n);
    CHECK(W.r->peer[0].state[1] == CTL_KEY_PENDING && W.r->peer[0].state[0] == CTL_KEY_ACTIVE && ctl_sesstab_count(&W.r->sess, 0, CTL_S_CONFIRMED) == 2);
    w_connect_with(n, &n2, W.r->server[0].pk, l2);
    w_advance(2 * CTL_SEC);
    CHECK(w_handshake(n) && W.r->peer[0].state[1] == CTL_KEY_ACTIVE && W.r->peer[0].state[0] == CTL_KEY_NONE && ctl_sesstab_count(&W.r->sess, 0, 0) == 1);
    CHECK(!W.disk.peer[0].load.key[0].state && W.disk.peer[0].load.loc[0].used && !W.disk.peer[0].load.loc[1].used && w_call(n, CTL_OP_STATUS, NULL, 0) == CTL_ST_OK);
    w_connect_with(m, &k->key, W.r->server[0].pk, l0);
    w_advance(2 * CTL_SEC);
    CHECK(!w_handshake(m));
    /* a PENDING key ends after 7 days */
    ctl_peer_budget_init(&W.r->peer[0].budget, W.now.mono);
    CHECK(rotate(n, &n2, &n1, l1) == CTL_ST_OK);
    w_stop();
    CHECK(w_start() == 0 && W.r->peer[0].state[0] == CTL_KEY_PENDING);
    w_advance(7ULL * 86400 * CTL_SEC - CTL_SEC);
    ctl_resp_tick(W.r, W.now);
    CHECK(W.r->peer[0].state[0] == CTL_KEY_PENDING);
    w_advance(61 * CTL_SEC);
    ctl_resp_tick(W.r, W.now);
    CHECK(W.r->peer[0].state[0] == CTL_KEY_NONE && W.disk.peer[0].load.key[0].state == CTL_KEY_NONE && W.r->peer[0].state[1] == CTL_KEY_ACTIVE);
    ctl_sig_free(&n1);
    ctl_sig_free(&n2);
    w_end();
}

static void rotate_server(void) {
    uint8_t nl[16], again[16];
    ctl_sigkey_t next, x;
    unsigned left;
    w_begin();
    w_client_t *k = w_peer(0, "a", CTL_R_READ), *b = w_peer(1, "b", CTL_R_READ);
    CHECK(w_handshake(k) && w_handshake(b));
    CHECK(w_call(k, CTL_OP_KEY_NEXT_ACK, NULL, 0) == CTL_ST_PRECONDITION && ctl_resp_rotate_finish(W.r, W.now, true, &left) == CTL_ERR_NOT_FOUND);
    ctl_sigkey_t n1 = new_key();
    CHECK(rotate(k, &k->key, &n1, nl) == CTL_ST_OK && ctl_resp_rotate_server(W.r, false) == CTL_ERR_BUSY);
    W.peers_fail = 1;
    CHECK(ctl_resp_rotate_server(W.r, true) == CTL_ERR_IO && !W.r->have_next);
    W.server_fail = 1;
    CHECK(ctl_resp_rotate_server(W.r, true) == CTL_ERR_IO && !W.r->have_next && W.r->peer[0].state[1] == CTL_KEY_NONE);
    CHECK(ctl_resp_rotate_server(W.r, true) == CTL_OK && W.disk.have_next && ctl_resp_rotate_server(W.r, true) == CTL_ERR);
    CHECK(rotate(k, &k->key, &n1, nl) == CTL_ST_BUSY);                   /* M-4 */
    /* NEXT_KEY: not without a locator on the disk */
    W.peers_fail = 1;
    CHECK(w_call(k, CTL_OP_HELLO, NULL, 0) == CTL_ST_OK && ctl_next_key_check(W.c, &k->s, &k->in.server, k->key.h, k->body, k->body_len, &next, nl) == 0);
    W.replay_fail = 1;
    CHECK(w_call(k, CTL_OP_HELLO, NULL, 0) == CTL_ST_OK && ctl_next_key_check(W.c, &k->s, &k->in.server, k->key.h, k->body, k->body_len, &next, nl) == 0);
    CHECK(w_call(k, CTL_OP_HELLO, NULL, 0) == CTL_ST_OK && ctl_next_key_check(W.c, &k->s, &k->in.server, k->key.h, k->body, k->body_len, &next, nl) == 1);
    CHECK(memcmp(next.h, W.r->server[1].h, 48) == 0);
    static uint8_t hello[16384];
    const size_t hl = k->body_len;
    memcpy(hello, k->body, hl);
    CHECK(w_call(k, CTL_OP_HELLO, NULL, 0) == CTL_ST_OK && k->body_len == hl);
    ctl_tlv_t t1, t2;                                                    /* signed once per session: the same bytes */
    CHECK(ctl_tlv_find(hello, hl, CTL_T_SIG_NEW, &t1) && ctl_tlv_find(k->body, hl, CTL_T_SIG_NEW, &t2) && memcmp(t1.val, t2.val, CTL_SIG_LEN) == 0);
    /* the client checks it: another session, a changed signature, no locator */
    CHECK(ctl_next_key_check(W.c, &b->s, &k->in.server, k->key.h, hello, hl, &x, again) == CTL_ERR);
    const size_t at = (size_t)(t1.val - hello);
    hello[at + 9] ^= 1;
    CHECK(ctl_next_key_check(W.c, &k->s, &k->in.server, k->key.h, hello, hl, &x, again) == CTL_ERR);
    CHECK(ctl_tlv_find(hello, hl, CTL_T_NEW_PUBKEY, &t1) && ctl_next_key_check(W.c, &k->s, &k->in.server, k->key.h, t1.val - 6, 6 + CTL_PK_LEN, &x, again) == CTL_ERR);
    W.peers_fail = 1;
    CHECK(w_call(k, CTL_OP_KEY_NEXT_ACK, NULL, 0) == CTL_ST_FAILED && !W.r->peer[0].next_acked);
    CHECK(w_call(k, CTL_OP_KEY_NEXT_ACK, NULL, 0) == CTL_ST_OK && W.disk.peer[0].load.next_acked && w_call(k, CTL_OP_KEY_NEXT_ACK, NULL, 0) == CTL_ST_OK);
    CHECK(w_call(k, CTL_OP_HELLO, NULL, 0) == CTL_ST_OK && ctl_next_key_check(W.c, &k->s, &k->in.server, k->key.h, k->body, k->body_len, &x, again) == 0);
    /* the locator decides which key signs */
    w_connect_with(k, &k->key, next.pk, nl);
    w_advance(2 * CTL_SEC);
    CHECK(w_handshake(k) && w_call(k, CTL_OP_HELLO, NULL, 0) == CTL_ST_OK);
    /* a restart in the middle */
    w_stop();
    CHECK(w_start() == 0 && W.r->have_next && W.r->peer[0].next_acked && !W.r->peer[1].next_acked);
    w_connect_with(k, &k->key, next.pk, nl);
    w_advance(2 * CTL_SEC);
    CHECK(w_handshake(k));
    /* finish: not while a window is open, not without --force while b has not confirmed */
    CHECK(ctl_resp_enroll(W.r, W.now, "c", CTL_R_READ, 1, NULL, NULL, g_code) == CTL_OK && ctl_resp_rotate_finish(W.r, W.now, true, &left) == CTL_ERR_BUSY && ctl_resp_cancel(W.r, W.now) == CTL_OK);
    CHECK(ctl_resp_rotate_finish(W.r, W.now, false, &left) == CTL_ERR_LIMIT && left == 1);
    W.peers_fail = 1;
    CHECK(ctl_resp_rotate_finish(W.r, W.now, true, &left) == CTL_ERR_IO && W.r->have_next && W.r->peer[1].used);
    W.server_fail = 1;                                                   /* `peers` is written, server.key is not: the command is repeated */
    CHECK(ctl_resp_rotate_finish(W.r, W.now, true, &left) == CTL_ERR_IO && W.r->have_next && !W.r->peer[1].used);
    w_stop();
    CHECK(w_start() == 0 && W.r->have_next);
    CHECK(ctl_resp_rotate_finish(W.r, W.now, false, &left) == CTL_OK && !W.r->have_next && !W.disk.have_next && memcmp(W.r->server[0].h, next.h, 48) == 0);
    w_connect_with(k, &k->key, next.pk, nl);
    w_advance(2 * CTL_SEC);
    CHECK(w_handshake(k));
    w_stop();
    CHECK(w_start() == 0);
    w_connect_with(k, &k->key, next.pk, nl);
    w_advance(2 * CTL_SEC);
    CHECK(w_handshake(k));
    ctl_sig_free(&next);
    ctl_sig_free(&n1);
    w_end();
}

static bool disk_says_next(void) {                                       /* `peers` speaks of a NEXT server key */
    for (unsigned i = 0; i < W.disk.npeers; i++) {
        const ctl_peer_load_t *p = &W.disk.peer[i].load;
        if (p->next_acked || (p->loc[0].used && p->loc[0].server) || (p->loc[1].used && p->loc[1].server)) return true;
    }
    return false;
}

/* The second rotation of the server's key.  After the first one `peers` still says that the peer has confirmed NEXT and that its locator is NEXT's; with
 * another NEXT beside it that would lock the peer out at the next start. */
static void rotate_server_again(void) {
    uint8_t nl[16], nl2[16];
    ctl_sigkey_t next, next2;
    unsigned left;
    w_begin();
    w_client_t *k = w_peer(0, "a", CTL_R_READ);
    CHECK(w_handshake(k) && ctl_resp_rotate_server(W.r, false) == CTL_OK);
    CHECK(w_call(k, CTL_OP_HELLO, NULL, 0) == CTL_ST_OK && ctl_next_key_check(W.c, &k->s, &k->in.server, k->key.h, k->body, k->body_len, &next, nl) == 1);
    CHECK(w_call(k, CTL_OP_KEY_NEXT_ACK, NULL, 0) == CTL_ST_OK);
    /* an enrollment window that is over does not hold --finish up, also when no tick has come since */
    CHECK(ctl_resp_enroll(W.r, W.now, "c", CTL_R_READ, 1, NULL, NULL, g_code) == CTL_OK);
    w_advance(60 * CTL_SEC - 1);
    CHECK(ctl_resp_rotate_finish(W.r, W.now, false, &left) == CTL_ERR_BUSY && W.r->win.open);
    w_advance(1);
    CHECK(W.r->win.open && ctl_resp_rotate_finish(W.r, W.now, false, &left) == CTL_OK && left == 0 && !W.r->win.open);
    CHECK(disk_says_next() && !W.disk.have_next);
    w_stop();
    CHECK(w_start() == 0 && !W.r->have_next && !W.r->peer[0].next_acked);
    for (int l = 0; l < CTL_LOCATORS; l++) CHECK(!W.r->loc[l].used || W.r->loc[l].server == 0);
    /* neither file can be written: server.key keeps its one key */
    W.peers_fail = 1;
    CHECK(ctl_resp_rotate_server(W.r, false) == CTL_ERR_IO && !W.r->have_next && !W.disk.have_next);
    W.server_fail = 1;
    CHECK(ctl_resp_rotate_server(W.r, false) == CTL_ERR_IO && !W.r->have_next && !W.disk.have_next && !disk_says_next());
    for (int i = 0; i < 2; i++) {
        if (i) CHECK(ctl_resp_rotate_server(W.r, false) == CTL_OK && W.disk.have_next && !disk_says_next());
        w_stop();
        CHECK(w_start() == 0 && W.r->have_next == (i == 1) && !W.r->peer[0].next_acked);
        w_connect_with(k, &k->key, next.pk, nl);                         /* the key that the peer knows is the current one */
        w_advance(20 * CTL_SEC);
        CHECK(w_handshake(k));
    }
    CHECK(ctl_resp_rotate_finish(W.r, W.now, false, &left) == CTL_ERR_LIMIT && left == 1);     /* it has not seen the second NEXT */
    CHECK(w_call(k, CTL_OP_HELLO, NULL, 0) == CTL_ST_OK && ctl_next_key_check(W.c, &k->s, &k->in.server, k->key.h, k->body, k->body_len, &next2, nl2) == 1);
    CHECK(ctl_resp_rotate_finish(W.r, W.now, false, &left) == CTL_ERR_LIMIT && w_call(k, CTL_OP_KEY_NEXT_ACK, NULL, 0) == CTL_ST_OK);
    CHECK(ctl_resp_rotate_finish(W.r, W.now, false, &left) == CTL_OK && memcmp(W.r->server[0].h, next2.h, 48) == 0);
    w_connect_with(k, &k->key, next2.pk, nl2);
    w_advance(20 * CTL_SEC);
    CHECK(w_handshake(k));
    ctl_sig_free(&next);
    ctl_sig_free(&next2);
    w_end();
}

/* ================================================= revocation and the clock (10.3, 10.4) ================================================= */

static void revocation(void) {
    w_begin();
    w_client_t *k = w_peer(0, "a", CTL_R_READ), *b = w_peer(1, "b", CTL_R_READ);
    CHECK(w_handshake(k) && w_handshake(b));
    CHECK(ctl_resp_revoke(W.r, "nobody") == CTL_ERR_NOT_FOUND);
    const uint64_t sent = W.to_client;
    CHECK(ctl_resp_revoke(W.r, "a") == CTL_OK && W.disk.npeers == 1 && W.disk.nrevoked == 1 && ctl_sesstab_count(&W.r->sess, -1, 0) == 1);
    uint32_t st;
    CHECK(ctl_rpc_send(&k->s.conn, W.now.mono, CTL_OP_STATUS, (const uint8_t[16]){ 1 }, 1000, NULL, 0, &st) == CTL_OK);
    W.cl[1].up = false;
    w_run(20 * CTL_MSEC);
    w_connect_with(k, &k->key, W.r->server[0].pk, k->in.locator);
    CHECK(!w_handshake(k) && W.to_client == sent);                       /* 0 bytes, also in the open session */
    W.cl[1].up = true;
    W.peers_fail = 1;
    CHECK(ctl_resp_revoke(W.r, "b") == CTL_ERR_IO && W.logs[CTL_LOG_CRIT] == 1 && ctl_resp_find_peer(W.r, "b") < 0);       /* gone from memory all the same */
    /* once more: it is stored as soon as the file can be written, and only the names of this list are known */
    W.peers_fail = 2;
    CHECK(W.disk.npeers == 1 && ctl_resp_revoke(W.r, "b") == CTL_ERR_IO && ctl_resp_revoke(W.r, "nobody") == CTL_ERR_NOT_FOUND && W.r->unsaved);
    CHECK(ctl_resp_revoke(W.r, "b") == CTL_OK && W.disk.npeers == 0 && W.disk.nrevoked == 2 && !W.r->unsaved && ctl_resp_revoke(W.r, "b") == CTL_ERR_NOT_FOUND);
    /* another change that is stored brings it along */
    k = w_peer(2, "c", CTL_R_READ);
    b = w_peer(3, "d", CTL_R_READ);
    W.peers_fail = 1;
    CHECK(ctl_resp_revoke(W.r, "c") == CTL_ERR_IO && W.disk.npeers == 2 && ctl_resp_revoke(W.r, "d") == CTL_OK && W.disk.npeers == 0 && W.disk.nrevoked == 4 && !W.r->unsaved);
    /* ... and who repeats the command for "c" hears that it is done, once */
    CHECK(ctl_resp_revoke(W.r, "c") == CTL_OK && ctl_resp_revoke(W.r, "c") == CTL_ERR_NOT_FOUND);
    w_peer(4, "e", CTL_R_READ);
    w_peer(5, "f", CTL_R_READ);
    W.peers_fail = 1;
    CHECK(ctl_resp_revoke(W.r, "e") == CTL_ERR_IO && ctl_resp_revoke(W.r, "f") == CTL_OK);
    w_peer(6, "g", CTL_R_READ);
    W.peers_fail = 1;                                                    /* a new failure: the names of the earlier one are forgotten */
    CHECK(ctl_resp_revoke(W.r, "g") == CTL_ERR_IO && W.r->nunsaved == 1 && ctl_resp_revoke(W.r, "e") == CTL_ERR_NOT_FOUND && ctl_resp_revoke(W.r, "g") == CTL_OK);
    w_end();
}

/* a peer that is out because both clocks were ahead comes back with the same key, and what was recorded in that time is of no use */
static void remove_peer(void) {
    static w_dgram_t g[8];
    w_begin();
    w_client_t *k = w_peer(0, "a", CTL_R_READ), *b = w_peer(1, "b", CTL_R_READ);
    CHECK(ctl_resp_remove(W.r, "nobody") == CTL_ERR_NOT_FOUND && w_handshake(b));
    W.now.wall += 1000 * CTL_SEC;                                        /* both clocks were ahead, and a handshake worked */
    ctl_resp_tick(W.r, W.now);
    CHECK(w_handshake(k));
    k->last_sent = 0;
    w_connect_with(k, &k->key, W.r->server[0].pk, W.disk.peer[0].locator[0]);
    hs1_take(k, g);                                                      /* one that never arrives, and that somebody keeps */
    W.now.wall -= 1000 * CTL_SEC;
    ctl_resp_tick(W.r, W.now);
    k->last_sent = 0;
    w_connect_with(k, &k->key, W.r->server[0].pk, W.disk.peer[0].locator[0]);
    CHECK(!w_handshake(k));
    const int rec = W.r->loc[0].replay;
    const uint64_t until = ctl_replay_out_until(&W.r->replay, rec, W.now);
    CHECK(until > W.now.wall + 990 * CTL_SEC && until < W.now.wall + 1010 * CTL_SEC);
    CHECK(ctl_resp_remove(W.r, "a") == CTL_OK && ctl_resp_find_peer(W.r, "a") < 0 && W.disk.npeers == 1 && W.disk.nrevoked == 0 && !W.r->replay.rec[rec].used && strstr(W.last_log, "its key is not revoked"));
    k->last_sent = 0;
    CHECK(ctl_resp_enroll(W.r, W.now, "a", CTL_R_READ, 10, NULL, k->key.pk, g_code) == CTL_OK);
    enroll_with(k);
    CHECK(w_handshake(k) && w_call(k, CTL_OP_ENROLL_CONFIRM, NULL, 0) == CTL_ST_OK && ctl_resp_find_peer(W.r, "a") >= 0 && W.disk.npeers == 2);
    for (int s = 0; s < 1000; s += 10) w_advance(10 * CTL_SEC);          /* the time that its timestamp names */
    const uint64_t answers = W.to_client, unknown = drops(CTL_D_LOCATOR);
    for (int i = 0; i < 6; i++) give(&g[i]);
    CHECK(W.to_client == answers && drops(CTL_D_LOCATOR) == unknown + 6);
    /* not stored: as with a revocation, and each of the two commands knows its own */
    W.peers_fail = 2;
    CHECK(ctl_resp_remove(W.r, "b") == CTL_ERR_IO && strstr(W.last_log, "removed in memory only") && W.logs[CTL_LOG_CRIT] == 1 && ctl_resp_find_peer(W.r, "b") < 0 && W.disk.npeers == 2);
    CHECK(ctl_resp_remove(W.r, "b") == CTL_ERR_IO && ctl_resp_revoke(W.r, "b") == CTL_ERR_NOT_FOUND && W.disk.npeers == 1 && W.disk.nrevoked == 0);
    CHECK(ctl_resp_remove(W.r, "b") == CTL_OK && ctl_resp_remove(W.r, "b") == CTL_ERR_NOT_FOUND);
    W.peers_fail = 1;
    CHECK(ctl_resp_revoke(W.r, "a") == CTL_ERR_IO && ctl_resp_remove(W.r, "a") == CTL_ERR_NOT_FOUND && ctl_resp_revoke(W.r, "a") == CTL_OK && W.disk.npeers == 0 && W.disk.nrevoked == 1);
    w_end();
}

/* enrolls the client under this name, with its key announced */
static bool enroll_known(w_client_t *k, const char *name) {
    k->last_sent = 0;
    if (ctl_resp_enroll(W.r, W.now, name, CTL_R_READ, 10, NULL, k->key.pk, g_code) != CTL_OK) return false;
    enroll_with(k);
    return w_handshake(k) && w_call(k, CTL_OP_ENROLL_CONFIRM, NULL, 0) == CTL_ST_OK && ctl_resp_find_peer(W.r, name) >= 0;
}

/* What is noted about a peer whose revocation was not stored must not answer for another one that got its name later */
static void unsaved_name_again(void) {
    for (int how = 0; how < 2; how++) {                                  /* the first one was revoked, or removed */
        int (*const first)(ctl_resp_t *, const char *) = how ? ctl_resp_remove : ctl_resp_revoke;
        int (*const second)(ctl_resp_t *, const char *) = how ? ctl_resp_revoke : ctl_resp_remove;
        w_begin();
        w_peer(0, "n", CTL_R_READ);
        w_peer(1, "o", CTL_R_READ);
        w_peer(2, "q", CTL_R_READ);
        W.peers_fail = 2;
        CHECK(first(W.r, "n") == CTL_ERR_IO && first(W.r, "o") == CTL_ERR_IO && W.r->unsaved);
        CHECK(ctl_resp_remove(W.r, "q") == CTL_OK && !W.r->unsaved && W.r->nunsaved == 2);          /* another change has stored both */
        CHECK(enroll_known(w_client(3), "n") && W.r->nunsaved == 1);
        const unsigned listed = W.disk.nrevoked;
        CHECK(second(W.r, "n") == CTL_OK && first(W.r, "n") == CTL_ERR_NOT_FOUND && W.disk.nrevoked == listed + (how ? 1 : 0));
        CHECK(first(W.r, "o") == CTL_OK && first(W.r, "o") == CTL_ERR_NOT_FOUND);                   /* (the other note is as it was) */
        w_end();
    }
}

/* removed while its own key is changing: both keys and both locators go, and it can come back with either of them */
static void remove_rotating(void) {
    static w_dgram_t g[2][8];
    uint8_t l0[16], l1[16];
    for (int with = 0; with < 2; with++) {
        w_begin();
        w_client_t *k = w_peer(0, "a", CTL_R_READ), *m = w_client(1);
        memcpy(l0, W.disk.peer[0].locator[0], 16);
        CHECK(w_handshake(k));
        ctl_sigkey_t n = new_key();
        CHECK(rotate(k, &k->key, &n, l1) == CTL_ST_OK && W.r->peer[0].state[1] == CTL_KEY_PENDING && W.disk.peer[0].load.loc[1].used);
        w_advance(2 * CTL_SEC);
        w_connect_with(m, &k->key, W.r->server[0].pk, l0);
        hs1_take(m, g[0]);
        w_advance(2 * CTL_SEC);
        w_connect_with(m, &n, W.r->server[0].pk, l1);
        hs1_take(m, g[1]);
        CHECK(ctl_resp_remove(W.r, "a") == CTL_OK && W.disk.npeers == 0 && W.disk.nrevoked == 0 && ctl_sesstab_count(&W.r->sess, -1, 0) == 0);
        for (int l = 0; l < CTL_LOCATORS; l++) CHECK(!W.r->loc[l].used);
        for (int i = 0; i < CTL_REPLAY_RECORDS; i++) CHECK(!W.r->replay.rec[i].used);
        const uint64_t answers = W.to_client;
        for (int i = 0; i < 12; i++) give(&g[i / 6][i % 6]);
        CHECK(W.to_client == answers);                                   /* neither locator is known */
        if (with) {                                                      /* the new key, which no session had confirmed */
            const ctl_sigkey_t old = k->key;
            k->key = n;
            n = old;
        }
        CHECK(enroll_known(k, "a") && W.disk.npeers == 1 && W.r->peer[0].state[0] == CTL_KEY_ACTIVE && W.r->peer[0].state[1] == CTL_KEY_NONE);
        for (int i = 0; i < 12; i++) give(&g[i / 6][i % 6]);
        W.qn = 0;
        w_stop();
        CHECK(w_start() == 0);
        w_connect_with(k, &k->key, W.r->server[0].pk, W.disk.peer[0].locator[0]);
        w_advance(20 * CTL_SEC);
        CHECK(w_handshake(k) && rotate(k, &k->key, &n, l1) == CTL_ST_OK);      /* the rotation to the other key begins anew, and ends */
        w_connect_with(m, &n, W.r->server[0].pk, l1);
        w_advance(20 * CTL_SEC);
        CHECK(w_handshake(m) && W.r->peer[0].state[0] == CTL_KEY_NONE && W.r->peer[0].state[1] == CTL_KEY_ACTIVE);
        ctl_sig_free(&n);
        w_end();
    }
}

/* a new allow-from or ceiling holds for the sessions that are open */
static void policy(void) {
    w_begin();
    w_client_t *k = w_peer(0, "a", CTL_R_READ | CTL_R_NOTIFY), *b = w_peer(1, "b", CTL_R_READ);
    CHECK(w_handshake(k) && w_handshake(b));
    CHECK(ctl_resp_policy(W.r, W.now, CTL_R_ALL) == 0 && ctl_sesstab_count(&W.r->sess, -1, 0) == 2);
    /* a right that only one of them has: its session ends with CLOSE, the other one goes on */
    CHECK(ctl_resp_policy(W.r, W.now, CTL_R_ALL & ~CTL_R_NOTIFY) == 1 && ctl_sesstab_count(&W.r->sess, -1, 0) == 1);
    w_run(20 * CTL_MSEC);
    CHECK(k->s.conn.closed && !b->s.conn.closed && w_call(b, CTL_OP_STATUS, NULL, 0) == CTL_ST_OK);
    CHECK(ctl_resp_policy(W.r, W.now, CTL_R_ALL) == 0);                  /* wider: nobody notices */
    /* an address that is not allowed any more: the end without an octet, and nothing that comes from there is done */
    const uint64_t sent = W.to_client;
    const unsigned execs = W.execs;
    uint32_t st;
    W.refuse_all = true;
    CHECK(ctl_resp_policy(W.r, W.now, CTL_R_ALL) == 1 && ctl_sesstab_count(&W.r->sess, -1, 0) == 0);
    CHECK(ctl_rpc_send(&b->s.conn, W.now.mono, CTL_OP_STATUS, (const uint8_t[16]){ 7 }, 1000, NULL, 0, &st) == CTL_OK);
    w_run(50 * CTL_MSEC);
    CHECK(W.to_client == sent && W.execs == execs);
    /* also that of an enrollment; its window stays */
    W.refuse_all = false;
    w_client_t *n = w_client(2);
    CHECK(ctl_resp_enroll(W.r, W.now, "p", CTL_R_READ, 10, NULL, NULL, g_code) == CTL_OK);
    enroll_with(n);
    CHECK(w_handshake(n) && ctl_resp_policy(W.r, W.now, 0) == 0 && ctl_sesstab_count(&W.r->sess, -1, 0) == 1);
    W.refuse_all = true;
    CHECK(ctl_resp_policy(W.r, W.now, 0) == 1 && W.r->win.open);
    w_end();
}

/* what ctl_resp_load_peer() refuses */
static void load_checks(void) {
    w_begin();
    w_client_t *k = w_client(0), *m = w_client(1);
    const uint8_t la[16] = { 1 }, lb[16] = { 2 };
    ctl_peer_load_t p = { .name = "a", .rights = 1, .key[0] = { .state = CTL_KEY_ACTIVE, .pk = k->key.pk }, .loc[0] = { .used = true, .locator = la } }, q;
    CHECK(ctl_resp_load_peer(W.r, &p, W.now) == 0 && ctl_resp_load_peer(W.r, &p, W.now) == CTL_ERR);
#define BAD(change) do { q = p; q.name = "b"; q.key[0].pk = m->key.pk; q.loc[0].locator = lb; change; CHECK(ctl_resp_load_peer(W.r, &q, W.now) == CTL_ERR && ctl_resp_find_peer(W.r, "b") < 0); } while (0)
    BAD(q.name = "");
    BAD(q.key[0].state = CTL_KEY_PENDING);                               /* no ACTIVE key */
    BAD(q.key[0].pk = k->key.pk);                                        /* of another peer */
    BAD(q.key[0].pk = W.r->server[0].pk);
    BAD(q.loc[0].locator = la);
    BAD(q.loc[0].key = 1);                                               /* a key that is not there */
    BAD(q.loc[0].key = 2);
    BAD((q.loc[1] = q.loc[0]));                                          /* the same locator twice */
    BAD(do {} while (0); q.name = "x y");
    q = p;
    q.name = "b";
    q.key[0].pk = m->key.pk;
    q.loc[0].locator = lb;
    CHECK(ctl_resp_load_peer(W.r, &q, W.now) == 1);
    w_end();
}

static void state_machines(void) {
    RUN(hs_success);
    RUN(hs_loss_and_resend);
    RUN(hs_initiator_clock);
    RUN(hs_order_of_checks);
    RUN(session_table_full);
    RUN(hs_after_the_signature);
    RUN(hs_forged_answers);
    RUN(hs_restart);
    RUN(enroll_approved);
    RUN(enroll_call_budget);
    RUN(enroll_rejected);
    RUN(enroll_two_keys);
    RUN(enroll_late_second_key);
    RUN(enroll_expected);
    RUN(enroll_key_rules);
    RUN(enroll_key_taken);
    RUN(rekey_without_credit);
    RUN(rotate_peer);
    RUN(rotate_server);
    RUN(rotate_server_again);
    RUN(revocation);
    RUN(remove_peer);
    RUN(unsaved_name_again);
    RUN(remove_rotating);
    RUN(policy);
    RUN(load_checks);
}

int main(void) {
    ctl_crypto_new(&W.c);
    CHECK(W.c);
    printf("test_ctl_proto\n");
    RUN(buckets);
    RUN(budgets);
    RUN(reassembly);
    RUN(candidates);
    RUN(replay_records);
    RUN(out_until);
    printf(" with the toy algorithms\n");
    t_fake_pq = true;
    state_machines();
    t_fake_pq = false;
    if (ctl_crypto_has_pq(W.c)) {
        printf(" with ML-KEM-1024 and ML-DSA-87\n");
        state_machines();
    } else {
        ctl_init_t i;
        ctl_resp_t *r;
        ctl_sigkey_t k = { .pkey = NULL };
        CHECK(ctl_init_enroll(&i, W.c, &k, "x", "y") == CTL_ERR_NO_PQ && ctl_init_connect(&i, W.c, &k, k.pk, k.pk) == CTL_ERR_NO_PQ && ctl_resp_new(&r, W.c, &W_CB, "a", k.pk, NULL, 1, 1, W.now) == CTL_ERR_NO_PQ);
        t_no_pq("the state machines with the real algorithms");
    }
    ctl_crypto_free(W.c);
    printf("PASS: test_ctl_proto\n");
    return 0;
}
