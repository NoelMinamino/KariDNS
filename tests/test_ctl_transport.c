/*
 * test_ctl_transport.c - replay window, acknowledgements, congestion control, streams, sessions, RPC and bulk transfer of the control channel,
 * against docs/kdctl1-spec.md 6.4, 7.4 and 11 to 13.  Nothing here needs ML-KEM or ML-DSA, so all of it runs with every supported OpenSSL.
 */
#include "ctl_bulk.h"
#include "ctl_rpc.h"
#include "ctl_test.h"

static ctl_crypto_t *C;

/* ================================================= replay window (7.4) ================================================= */

static void replay_window(void) {
    static ctl_window_t w;
    static uint8_t seen[200000];
    uint64_t top = 0;                                                    /* the largest number, plus 1 */
    memset(&w, 0, sizeof(w));
    CHECK(ctl_window_new(&w, 0) && ctl_window_new(&w, 1ULL << 40));
    for (int i = 0; i < 300000 && top < 190000; i++) {
        const uint64_t r = t_rand() % 100;
        const uint64_t pn = r < 60 ? top : r < 98 ? (top > 5000 ? top - t_rand() % 5000 : t_rand() % (top + 1)) : top + t_rand() % (r == 99 ? 9000 : 100);
        const bool want = pn >= top || (top - pn <= CTL_WINDOW && !seen[pn]);
        CHECK(ctl_window_new(&w, pn) == want);
        if (!want) continue;
        ctl_window_mark(&w, pn);
        seen[pn] = 1;
        if (pn >= top) top = pn + 1;
        CHECK(!ctl_window_new(&w, pn));
    }
    memset(&w, 0, sizeof(w));
    ctl_window_mark(&w, 10000);
    CHECK(!ctl_window_new(&w, 10000 - 4096) && ctl_window_new(&w, 10000 - 4095) && ctl_window_new(&w, 9999));
    ctl_window_mark(&w, 1ULL << 22);
    CHECK(!ctl_window_new(&w, 10001) && ctl_window_new(&w, (1ULL << 22) - 4095));
}

/* ================================================= spans ================================================= */

static bool in_spans(const ctl_spans_t *s, uint32_t x) {
    for (unsigned i = 0; i < s->n; i++) if (x >= s->r[i].a && x < s->r[i].b) return true;
    return false;
}

static void spans(void) {
    for (int round = 0; round < 4000; round++) {
        ctl_spans_t s = { .n = 0 };
        bool want[300] = { false };
        const bool force = round & 1;
        for (int k = 0; k < 25; k++) {
            const uint32_t a = (uint32_t)(t_rand() % 290), b = a + (uint32_t)(t_rand() % 10);
            const ctl_spans_t before = s;
            bool ok = true;
            if (force) ctl_spans_cover(&s, a, b);
            else ok = ctl_spans_add(&s, a, b);
            if (!ok) CHECK(before.n == CTL_SPANS && s.n == CTL_SPANS && memcmp(before.r, s.r, sizeof(s.r)) == 0);
            else for (uint32_t i = a; i < b; i++) want[i] = true;
            CHECK(s.n <= CTL_SPANS);
            for (unsigned i = 0; i < s.n; i++) CHECK(s.r[i].a < s.r[i].b && (i == 0 || s.r[i - 1].b < s.r[i].a));
            for (uint32_t i = 0; i < 300; i++) CHECK(want[i] ? in_spans(&s, i) : force || !in_spans(&s, i));
        }
        const uint32_t by = (uint32_t)(t_rand() % 300);
        ctl_spans_t t = s;
        ctl_spans_shift(&t, by);
        for (uint32_t i = by; i < 300; i++) CHECK(in_spans(&t, i - by) == in_spans(&s, i));
    }
}

/* ================================================= acknowledgements (11.3) ================================================= */

static void acknowledgements(void) {
    for (int round = 0; round < 300; round++) {
        ctl_ackgen_t g;
        static bool got[2000];
        uint64_t top = 0;
        bool full = false;
        memset(got, 0, sizeof(got));
        ctl_ackgen_init(&g);
        const unsigned loss = (unsigned)(t_rand() % 60);
        for (uint64_t pn = 0; pn < 1500; pn++) {
            uint64_t n = pn;
            if (t_rand() % 100 < loss) continue;
            if (t_rand() % 10 == 0 && pn > 50) n = pn - t_rand() % 50;   /* late */
            if (got[n]) continue;                                        /* the replay window keeps duplicates away */
            got[n] = true;
            if (n > top) top = n;
            ctl_ackgen_rx(&g, pn, n, true);
            full |= g.n == CTL_ACK_RANGES + 1;                           /* from now on the lowest ranges may have fallen off */
            if (t_rand() % 20) continue;
            uint8_t p[CTL_DATA_PLAIN_MAX];
            ctl_ack_t a;
            ctl_frame_t f;
            size_t off = 0;
            ctl_ackgen_build(&g, pn, &a);
            CHECK(g.due == UINT64_MAX && g.waiting == 0);
            const size_t len = ctl_put_ack(p, sizeof(p), &a);
            CHECK(len && ctl_frame_next(p, len, &off, &f) == 1 && f.type == CTL_F_ACK && f.u.ack.largest == top);
            uint64_t hi = top, lo = top + 1 - f.u.ack.first_len;
            for (unsigned r = 0;; r++) {                                 /* exactly what has come, from the largest down to the last range */
                for (uint64_t i = lo; i <= hi; i++) CHECK(got[i]);
                CHECK(lo == 0 || !got[lo - 1]);
                if (r == f.u.ack.n) break;
                hi = lo - 1 - f.u.ack.r[r].gap;
                for (uint64_t i = hi + 1; i < lo; i++) CHECK(!got[i]);
                lo = hi + 1 - f.u.ack.r[r].len;
            }
            if (!full) for (uint64_t i = 0; i < lo; i++) CHECK(!got[i]);
        }
    }
    ctl_ackgen_t g;                                                      /* when: the second one, or 25 ms, or at once after a gap */
    ctl_ackgen_init(&g);
    ctl_ackgen_rx(&g, 1000, 0, false);
    CHECK(g.due == UINT64_MAX);                                          /* an ACK is not acknowledged */
    ctl_ackgen_rx(&g, 2000, 1, true);
    CHECK(g.due == 2000 + 25000);
    ctl_ackgen_rx(&g, 3000, 2, true);
    CHECK(g.due == 3000);
    ctl_ack_t a;
    ctl_ackgen_build(&g, 5000, &a);
    CHECK(a.delay_us == 2000);
    ctl_ackgen_rx(&g, 6000, 5, true);
    CHECK(g.due == 6000);
}

/* ================================================= congestion control (11.4) ================================================= */

static unsigned g_acked, g_lost;
static void count(void *arg, const ctl_sent_t *s, bool acked) {
    (void)arg;
    (void)s;
    if (acked) g_acked++;
    else g_lost++;
}

static int ack1(ctl_cc_t *c, uint64_t t, uint64_t pn, uint32_t len, uint64_t next) {
    const ctl_ack_t a = { .largest = pn, .first_len = len };
    return ctl_cc_ack(c, t, &a, next, count, NULL);
}

static void congestion(void) {
    ctl_cc_t c;
    const ctl_sent_t w = { .what = CTL_W_DATA };
    uint64_t t = 1000000;
    uint32_t pn = 0;
    g_acked = g_lost = 0;
    CHECK(ctl_cc_init(&c, t, 40000, 100) == CTL_OK && c.granularity == CTL_MSEC && c.cwnd == 12000 && c.srtt == 40000 && c.rttvar == 20000 && ctl_cc_pto(&c) == 40000 + 80000 + 25000);
    CHECK(ctl_cc_deadline(&c) == UINT64_MAX);
    while (ctl_cc_may_send(&c, t)) ctl_cc_sent(&c, t, pn++, 1200, &w);
    CHECK(pn == 10 && ctl_cc_next_send(&c) == UINT64_MAX && c.flight == 12000 && ctl_cc_deadline(&c) == t + 145000);
    CHECK(ack1(&c, t, 10, 1, pn) == CTL_ERR);                            /* never sent */
    t += 40000;
    CHECK(ack1(&c, t, 9, 10, pn) == CTL_OK && g_acked == 10 && c.flight == 0 && c.n == 0 && c.cwnd == 24000 && c.srtt == 40000 && ctl_cc_deadline(&c) == UINT64_MAX);
    CHECK(ack1(&c, t, 9, 10, pn) == CTL_OK && g_acked == 10);            /* the same again */
    /* pacing: 1.25 windows per round trip after the burst */
    unsigned n = 0;
    for (uint64_t u = 0; u < 20000; u += 100) while (ctl_cc_may_send(&c, t + u)) {
        ctl_cc_sent(&c, t + u, pn++, 1200, &w);
        n++;
    }
    CHECK(n == 20);
    /* three later ones are acknowledged: lost; one event per round trip */
    t += 40000;
    const uint64_t cw = c.cwnd;
    CHECK(ack1(&c, t, pn - 1, 1, pn) == CTL_OK && g_lost >= 16 && c.congestion_events == 1 && c.cwnd >= cw / 2 && c.cwnd <= cw / 2 + 1200 && c.ssthresh == c.cwnd);
    t += 60000;
    ctl_cc_timer(&c, t, count, NULL);                                    /* the last two, by time */
    CHECK(c.congestion_events == 1 && g_lost == 19 && c.flight == 0 && c.n == 0);
    /* above ssthresh: one datagram per window */
    const uint64_t cw2 = c.cwnd;
    n = 0;
    while (ctl_cc_may_send(&c, t)) {
        ctl_cc_sent(&c, t, pn++, 1200, &w);
        n++;
    }
    t += 40000;
    CHECK(ack1(&c, t, pn - 1, n, pn) == CTL_OK && c.cwnd > cw2 && c.cwnd <= cw2 + 1200);
    /* PTO: two probes although the window is full, the wait doubles, and then persistent congestion */
    n = 0;
    while (ctl_cc_may_send(&c, t += 1000)) {
        ctl_cc_sent(&c, t, pn++, 1200, &w);
        n++;
    }
    const uint64_t pto = ctl_cc_pto(&c), last = c.last_sent;
    CHECK(ctl_cc_deadline(&c) == last + pto);
    ctl_cc_timer(&c, last + pto - 1, count, NULL);
    CHECK(c.pto_count == 0);
    ctl_cc_timer(&c, last + pto, count, NULL);
    CHECK(c.pto_count == 1 && c.probes == 2 && ctl_cc_may_send(&c, last + pto) && ctl_cc_next_send(&c) == 0 && c.congestion_events == 1);
    ctl_cc_sent(&c, last + pto, pn++, 1200, &w);
    ctl_cc_sent(&c, last + pto, pn++, 1200, &w);
    CHECK(c.probes == 0 && ctl_cc_deadline(&c) == last + pto + 2 * pto);
    ctl_cc_timer(&c, last + 3 * pto, count, NULL);
    ctl_cc_sent(&c, last + 3 * pto, pn++, 1200, &w);
    ctl_cc_timer(&c, last + 7 * pto, count, NULL);
    CHECK(c.pto_count == 3 && c.cwnd == CTL_CC_WINDOW_MIN);
    CHECK(ack1(&c, last + 7 * pto + 10, pn - 1, 1, pn) == CTL_OK && c.pto_count == 0 && c.flight == 0);
    ctl_cc_free(&c);

    /* without a sample 1 s is assumed, and the first one replaces it */
    CHECK(ctl_cc_init(&c, 5, 0, 1000) == CTL_OK && c.srtt == CTL_SEC && !c.have_rtt);
    ctl_cc_sent(&c, 5, 0, 1200, &w);
    CHECK(ack1(&c, 30005, 0, 1, 1) == CTL_OK && c.srtt == 30000 && c.rttvar == 15000 && c.min_rtt == 30000);
    /* never more than 1,024 packets */
    c.cwnd = 1 << 30;
    n = 0;
    pn = 1;
    for (t = 100000; t < 50000000 && ctl_cc_next_send(&c) != UINT64_MAX; t += 10) while (ctl_cc_may_send(&c, t)) {
        ctl_cc_sent(&c, t, pn++, 1200, &w);
        n++;
    }
    CHECK(n == 1024);
    /* ACK ranges against the ring */
    g_acked = 0;
    const ctl_ack_t a = { .largest = 1024, .first_len = 2, .n = 2, .r = { { 1, 3 }, { 1018, 1 } } };        /* 1024-1023, 1021-1019, 0 */
    CHECK(ctl_cc_ack(&c, t, &a, pn, count, NULL) == CTL_OK && g_acked == 5 && c.n <= 3 && c.flight_n <= 1);
    ctl_cc_free(&c);
}

/* ================================================= streams, with frames made by hand (11.2, 11.5) ================================================= */

static ctl_pool_t P;
static ctl_conn_t K;
static uint64_t g_pn, g_now;

static void conn_new(bool initiator, bool pool) {
    ctl_params_t mine, theirs;
    ctl_params_default(&mine, !initiator, 1);
    ctl_params_default(&theirs, initiator, 2);
    g_pn = 0;
    g_now = 1000 * CTL_SEC;
    ctl_pool_init(&P, 1000000000, g_now);
    CHECK(ctl_conn_init(&K, initiator, 3, pool ? &P : NULL, &mine, g_now, 10000, 1000) == CTL_OK);
    ctl_conn_set_peer_params(&K, &theirs);
}

static void conn_end(void) {
    ctl_conn_free(&K);
    CHECK(P.small == 0 && P.large == 0 && P.recv_bulk == 0);
}

static uint8_t g_frame[CTL_DATA_PLAIN_MAX];
static size_t g_len;
static int in(void) { return ctl_conn_rx(&K, g_now, g_pn++, g_frame, g_len); }

static int in_data(uint32_t id, uint64_t off, const void *p, size_t len, bool fin) {
    g_len = ctl_put_stream_hdr(g_frame, sizeof(g_frame), id, off, len, fin);
    CHECK(g_len);
    if (p) memcpy(g_frame + g_len, p, len);
    else memset(g_frame + g_len, 0, len);
    g_len += len;
    return in();
}
static int in_reset(uint32_t id, uint16_t code, uint64_t final) { return g_len = ctl_put_reset(g_frame, sizeof(g_frame), id, code, final), in(); }
static int in_stop(uint32_t id, uint16_t code) { return g_len = ctl_put_stop(g_frame, sizeof(g_frame), id, code), in(); }
static int in_max(uint32_t id, uint64_t limit) { return g_len = ctl_put_max_stream(g_frame, sizeof(g_frame), id, limit), in(); }
static int in_ping(void) { return g_len = ctl_put_ping(g_frame, sizeof(g_frame)), in(); }

/* everything the connection wants to send now; the last frame of each type is kept */
static struct { unsigned n[256]; ctl_frame_t f[256]; uint64_t stream_max[64]; uint16_t resets[64], stops[64]; size_t data; } O;
static uint8_t g_out[2000][CTL_DATA_PLAIN_MAX];
static void out(bool acked) {
    ctl_sent_t what;
    bool eliciting;
    size_t n;
    memset(&O, 0, sizeof(O));
    for (int i = 0; i < 2000 && (n = ctl_conn_build(&K, g_now, g_out[i], CTL_DATA_PLAIN_MAX, &what, &eliciting)) > 0; i++) {
        size_t off = 0;
        ctl_frame_t f;
        int r;
        while ((r = ctl_frame_next(g_out[i], n, &off, &f)) == 1) {
            O.n[f.type]++;
            O.f[f.type] = f;
            if (f.type == CTL_F_MAX_STREAM_DATA && f.u.max_stream.id < 64) O.stream_max[f.u.max_stream.id] = f.u.max_stream.limit;
            if (f.type == CTL_F_RESET_STREAM && f.u.reset.id < 64) O.resets[f.u.reset.id] = (uint16_t)(f.u.reset.code + 1);
            if (f.type == CTL_F_STOP_STREAM && f.u.stop.id < 64) O.stops[f.u.stop.id] = (uint16_t)(f.u.stop.code + 1);
            if (f.type == CTL_F_STREAM) O.data += f.u.stream.len;
        }
        CHECK(r == 0);
        const uint64_t pn = K.next_pn;
        ctl_conn_sent(&K, g_now, pn, n + CTL_DATA_OVERHEAD, &what, eliciting);
        if (!acked || !eliciting) continue;
        const ctl_ack_t a = { .largest = pn, .first_len = 1 };
        g_len = ctl_put_ack(g_frame, sizeof(g_frame), &a);
        g_now += 1000;
        CHECK(in() == CTL_OK);
    }
}

static void stream_numbers(void) {
    conn_new(false, true);
    for (uint32_t i = 0; i < 16; i++) CHECK(in_data(4 * i, 0, NULL, 1, false) == CTL_OK && !ctl_stream_find(&K, 4 * i)->discard);
    for (uint32_t i = 16; i < 32; i++) CHECK(in_data(4 * i, 0, NULL, 1, false) == CTL_OK && ctl_stream_find(&K, 4 * i)->discard);
    out(false);
    CHECK(O.n[CTL_F_RESET_STREAM] == 16 && O.n[CTL_F_STOP_STREAM] == 16 && O.f[CTL_F_RESET_STREAM].u.reset.code == CTL_ST_BUSY && O.f[CTL_F_STOP_STREAM].u.stop.code == CTL_ST_BUSY);
    CHECK(in_data(4 * 32, 0, NULL, 1, false) == CTL_ERR && K.close_code == CTL_CLOSE_FLOW_ERROR && K.closed);
    out(false);
    CHECK(O.n[CTL_F_CLOSE] == 1 && O.f[CTL_F_CLOSE].u.close.code == CTL_CLOSE_FLOW_ERROR && in_ping() == CTL_ERR);
    out(false);
    CHECK(O.n[CTL_F_CLOSE] == 0);
    conn_end();
    /* bulk: 2, and up to 4 with BUSY.  A higher number opens the lower ones. */
    conn_new(false, true);
    CHECK(in_data(4 * 2 + 2, 0, NULL, 1, false) == CTL_OK && ctl_stream_find(&K, 2) && !ctl_stream_find(&K, 6)->discard && ctl_stream_find(&K, 10)->discard);
    CHECK(in_data(4 * 4 + 2, 0, NULL, 1, false) == CTL_ERR);
    conn_end();
    /* the initiator allows none, and a frame for a stream that this side never opened is an error */
    conn_new(true, false);
    CHECK(in_data(1, 0, NULL, 1, false) == CTL_ERR && K.close_code == CTL_CLOSE_FLOW_ERROR);
    conn_end();
    conn_new(true, false);
    CHECK(in_stop(0, 1) == CTL_ERR);
    conn_end();
    /* this side stays below what the other announced */
    conn_new(true, false);
    for (uint32_t i = 0; i < 16; i++) CHECK(ctl_stream_open(&K, g_now, false)->id == 4 * i);
    CHECK(!ctl_stream_open(&K, g_now, false) && ctl_stream_open(&K, g_now, true)->id == 2 && ctl_stream_open(&K, g_now, true)->id == 6 && !ctl_stream_open(&K, g_now, true));
    CHECK(ctl_stream_is_mine(&K, 4) && !ctl_stream_is_mine(&K, 5) && ctl_stream_is_bulk(6) && !ctl_stream_is_bulk(4));
    conn_end();
    conn_new(false, true);
    CHECK(!ctl_stream_open(&K, g_now, false));                           /* the initiator has announced 0 */
    conn_end();
}

static void stream_flow(void) {
    /* the limit of a stream, and of all streams together */
    conn_new(false, true);
    CHECK(in_data(0, 65535, NULL, 1, false) == CTL_OK && in_data(0, 65535, NULL, 1, false) == CTL_OK && K.rx[0].sum == 65536);
    CHECK(in_data(4, 0, NULL, 1, false) == CTL_ERR && K.close_code == CTL_CLOSE_FLOW_ERROR);
    conn_end();
    conn_new(false, true);
    CHECK(in_data(0, 65536, NULL, 1, false) == CTL_ERR);
    conn_end();
    conn_new(false, true);
    CHECK(in_data(2, 4095, NULL, 1, false) == CTL_OK && in_data(6, 4095, NULL, 1, false) == CTL_OK && in_data(6, 4096, NULL, 1, false) == CTL_ERR);
    conn_end();
    /* the final size never changes */
    for (int k = 0; k < 5; k++) {
        conn_new(false, true);
        CHECK(in_data(0, 10, NULL, 10, k != 4) == CTL_OK);
        CHECK((k == 0 ? in_data(0, 10, NULL, 11, false) : k == 1 ? in_data(0, 10, NULL, 9, true) : k == 2 ? in_reset(0, 1, 21) : k == 3 ? in_reset(0, 1, 19) : in_data(0, 0, NULL, 5, true)) == CTL_ERR);
        CHECK(K.close_code == CTL_CLOSE_FLOW_ERROR);
        conn_end();
    }
    /* a bad frame ends the session */
    conn_new(false, true);
    g_len = 4;
    memset(g_frame, 0xff, 4);
    CHECK(in() == CTL_ERR && K.close_code == CTL_CLOSE_FRAME_ERROR);
    conn_end();
    conn_new(false, true);
    const ctl_ack_t a = { .largest = 5, .first_len = 1 };
    g_len = ctl_put_ack(g_frame, sizeof(g_frame), &a);
    CHECK(in() == CTL_ERR && K.close_code == CTL_CLOSE_FRAME_ERROR);
    conn_end();
    conn_new(false, true);
    g_len = ctl_put_close(g_frame, sizeof(g_frame), CTL_CLOSE_SHUTDOWN, "bye");
    CHECK(in() == CTL_OK && K.closed && !K.close_due && K.peer_close_code == CTL_CLOSE_SHUTDOWN);
    out(false);
    CHECK(O.n[CTL_F_CLOSE] == 0);
    conn_end();
    /* nine pieces with gaps: the packet of the ninth is not acknowledged */
    conn_new(false, true);
    for (uint64_t i = 1; i <= 8; i++) CHECK(in_data(0, 100 * i, NULL, 10, false) == CTL_OK);
    CHECK(in_data(0, 900, NULL, 10, false) == CTL_ERR_LIMIT && K.ag.r[0].hi == 7);
    CHECK(in_data(0, 0, NULL, 100, false) == CTL_OK && K.ag.r[0].hi == 9 && K.ag.n == 2 && ctl_stream_find(&K, 0)->rx_ready == 110);
    CHECK(in_data(0, 900, NULL, 10, false) == CTL_OK);
    conn_end();
    /* any order, any pieces, any repetition */
    static uint8_t data[60000];
    static struct { uint32_t a, n; } cut[600];
    t_fill(data, sizeof(data));
    for (int round = 0; round < 20; round++) {
        unsigned n = 0;
        conn_new(false, true);
        for (uint32_t a = 0; a < sizeof(data); n++) {
            cut[n].a = a;
            cut[n].n = 1 + (uint32_t)(t_rand() % 1100);
            if (a + cut[n].n > sizeof(data)) cut[n].n = (uint32_t)sizeof(data) - a;
            a += cut[n].n;
        }
        const unsigned total = n;
        while (n) {
            const unsigned i = (unsigned)(t_rand() % (n < 9 ? n : 9));   /* somewhere near the front */
            const int r = in_data(0, cut[i].a, data + cut[i].a, cut[i].n, cut[i].a + cut[i].n == sizeof(data));
            CHECK(r == CTL_OK || r == CTL_ERR_LIMIT);
            if (r != CTL_OK || t_rand() % 4 == 0) continue;
            memmove(&cut[i], &cut[i + 1], (total - i - 1) * sizeof(cut[0]));
            n--;
        }
        ctl_stream_t *s = ctl_stream_find(&K, 0);
        CHECK(ctl_stream_ended(s) && s->rx_ready == sizeof(data) && memcmp(ctl_stream_data(s), data, sizeof(data)) == 0);
        conn_end();
    }
}

static void stream_limits_sent(void) {
    conn_new(false, true);
    CHECK(in_data(0, 0, NULL, 100, false) == CTL_OK);
    ctl_stream_t *s = ctl_stream_find(&K, 0);
    out(true);
    CHECK(O.n[CTL_F_MAX_DATA] == 0);
    ctl_stream_consume(&K, s, 100);
    out(true);
    CHECK(O.n[CTL_F_MAX_DATA] == 0);                                     /* RPC credit goes out when ctl_rpc.c says so */
    ctl_stream_announce(&K, s, true);
    out(true);
    CHECK(O.n[CTL_F_MAX_DATA] == 1 && O.f[CTL_F_MAX_DATA].u.max_data.cls == 0 && O.f[CTL_F_MAX_DATA].u.max_data.limit == 65536 + 100 && O.stream_max[0] == 65636);
    /* a PING brings the limits as they are now (R2-M3) */
    CHECK(in_data(0, 100, NULL, 50, false) == CTL_OK);
    ctl_stream_consume(&K, s, 50);
    CHECK(in_ping() == CTL_OK);
    out(true);
    CHECK(O.n[CTL_F_MAX_DATA] == 2 && O.stream_max[0] == 65686 && O.f[CTL_F_MAX_DATA].u.max_data.cls == 1 && O.f[CTL_F_MAX_DATA].u.max_data.limit == 8192);
    /* a lost limit is sent again, with its present value */
    ctl_stream_announce(&K, s, true);
    out(false);
    CHECK(O.n[CTL_F_MAX_DATA] == 1);
    g_now = ctl_conn_deadline(&K, g_now);
    ctl_conn_tick(&K, g_now);
    out(false);
    CHECK(O.n[CTL_F_MAX_DATA] == 1 && O.stream_max[0] == 65686);
    /* bulk: after a quarter of the window */
    CHECK(in_data(2, 0, NULL, 1100, false) == CTL_OK && in_data(2, 1100, NULL, 948, false) == CTL_OK);
    s = ctl_stream_find(&K, 2);
    ctl_stream_consume(&K, s, 1023);
    CHECK(!s->rx_max && !K.rx[1].max_due);
    ctl_stream_consume(&K, s, 1);
    CHECK(s->rx_max && !K.rx[1].max_due);
    /* a larger window takes memory from the pool, and gives it back */
    CHECK(ctl_stream_window(&K, s, CTL_BULK_WINDOW_MIN) == CTL_OK && ctl_stream_window(&K, s, 1000) == CTL_OK && P.recv_bulk == CTL_BULK_WINDOW_MIN && P.recv_peer[3] == CTL_BULK_WINDOW_MIN);
    CHECK(ctl_stream_window(&K, s, 2 * CTL_BULK_WINDOW_MAX) == CTL_ERR_BUSY && ctl_stream_window(&K, s, CTL_BULK_WINDOW_MAX) == CTL_OK);
    out(false);
    conn_end();
    /* RESET_STREAM gives everything back that was sent on the stream */
    conn_new(false, true);
    CHECK(in_data(0, 1000, NULL, 1000, false) == CTL_OK && in_reset(0, CTL_ST_FAILED, 3000) == CTL_OK && K.rx[0].consumed == 3000 && K.rx[0].sum == 3000 && in_data(0, 0, NULL, 10, false) == CTL_OK);
    out(true);
    CHECK(O.resets[0] == CTL_ST_FAILED + 1 && O.f[CTL_F_MAX_DATA].u.max_data.limit == 65536 + 3000 && !ctl_stream_find(&K, 0));       /* the answer is given up too */
    CHECK(in_data(0, 0, NULL, 10, false) == CTL_OK && in_stop(0, 1) == CTL_OK && !ctl_stream_find(&K, 0));       /* late frames of an old stream */
    /* STOP_STREAM: bytes that are on their way still count */
    CHECK(in_data(4, 0, NULL, 500, false) == CTL_OK);
    s = ctl_stream_find(&K, 4);
    ctl_stream_stop(&K, s, CTL_ST_DENIED);
    ctl_stream_stop(&K, s, CTL_ST_DENIED);
    out(true);
    CHECK(O.stops[4] == CTL_ST_DENIED + 1 && in_data(4, 500, NULL, 500, true) == CTL_OK && K.rx[0].consumed == 4000 && s->used);
    ctl_stream_reset(&K, s, CTL_ST_DENIED);
    out(true);
    CHECK(!s->used);
    conn_end();
}

static void stream_sending(void) {
    static uint8_t big[100000];
    t_fill(big, sizeof(big));
    /* an RPC message leaves only when the credit covers all of it (11.5) */
    conn_new(true, false);
    ctl_env_t e = { .kind = CTL_RPC_REQUEST, .op = CTL_OP_STATUS, .deadline_ms = 1000, .body_len = 40000 };
    ctl_env_put(big, &e);
    ctl_stream_t *a = ctl_stream_open(&K, g_now, false), *b = ctl_stream_open(&K, g_now, false);
    CHECK(ctl_stream_reserve(&K, a, 40040) == CTL_OK && ctl_stream_reserve(&K, a, 1) == CTL_ERR && ctl_stream_room(a) == 40040 && ctl_stream_write(&K, a, g_now, big, 40041, true) == CTL_ERR);
    CHECK(ctl_stream_write(&K, a, g_now, big, 40040, true) == CTL_OK && ctl_stream_write(&K, a, g_now, big, 0, true) == CTL_ERR);
    CHECK(ctl_stream_reserve(&K, b, 40040) == CTL_OK && ctl_stream_write(&K, b, g_now, big, 40040, true) == CTL_OK);
    out(true);
    for (int i = 0; i < 100; i++) {
        const size_t d = O.data;
        g_now += 10000;
        out(true);
        O.data += d;
    }
    CHECK(O.data == 40040 && a->tx_done && !b->tx_sent && K.blocked && K.tx[0].used == 40040);
    /* the sender asks with a PING when nothing is in flight */
    const uint64_t at = ctl_conn_deadline(&K, g_now);
    CHECK(at < g_now + CTL_SEC);
    if (at > g_now) g_now = at;
    ctl_conn_tick(&K, g_now);
    out(true);
    CHECK(O.n[CTL_F_PING] == 1);
    g_len = ctl_put_max_data(g_frame, sizeof(g_frame), 0, 80080);
    CHECK(in() == CTL_OK);
    g_len = ctl_put_max_data(g_frame, sizeof(g_frame), 0, 10);           /* a smaller one is late */
    CHECK(in() == CTL_OK && K.tx[0].limit == 80080);
    g_len = ctl_put_max_stream(g_frame, sizeof(g_frame), 4, 70000);
    CHECK(in() == CTL_OK && b->tx_limit == 70000);
    size_t sum = 0;
    for (int i = 0; i < 100; i++) {
        g_now += 10000;
        out(true);
        sum += O.data;
    }
    CHECK(sum == 40040 && b->tx_done);
    /* 15 s without a packet while an answer is awaited: PING */
    g_now += CTL_KEEP_PING;
    ctl_conn_tick(&K, g_now);
    out(true);
    CHECK(O.n[CTL_F_PING] == 1);
    conn_end();

    /* a reset gives the credit back that was taken for bytes never sent */
    conn_new(true, false);
    a = ctl_stream_open(&K, g_now, false);
    CHECK(ctl_stream_reserve(&K, a, 40040) == CTL_OK && ctl_stream_write(&K, a, g_now, big, 40040, true) == CTL_OK);
    out(false);
    CHECK(a->tx_sent > 0 && a->tx_sent < 40040 && K.tx[0].used == 40040);
    const uint32_t sent = a->tx_sent;
    ctl_stream_reset(&K, a, CTL_ST_TIMEOUT);
    ctl_stream_reset(&K, a, CTL_ST_FAILED);
    CHECK(K.tx[0].used == sent && a->tx_final == sent && a->reset_code == CTL_ST_TIMEOUT);
    conn_end();

    /* STOP_STREAM of the other side ends sending */
    conn_new(true, false);
    a = ctl_stream_open(&K, g_now, false);
    CHECK(ctl_stream_reserve(&K, a, 40040) == CTL_OK && ctl_stream_write(&K, a, g_now, big, 40040, true) == CTL_OK && in_stop(0, CTL_ST_BUSY) == CTL_OK && a->stopped && a->reset_code == CTL_ST_BUSY && a->reset);
    conn_end();

    /* loss: what comes out again is what went in, whatever is lost */
    for (int round = 0; round < 20; round++) {
        size_t in_n = 0, have = 0;
        static bool there[100000];
        memset(there, 0, sizeof(there));
        conn_new(false, true);
        CHECK(in_data(2, 0, NULL, 1, false) == CTL_OK);
        ctl_stream_t *s = ctl_stream_find(&K, 2);
        s->tx_limit = K.tx[1].limit = 1 << 20;
        CHECK(ctl_stream_reserve(&K, s, 30000) == CTL_OK && P.large == 30000);
        bool fin = false;
        for (int step = 0; step < 100000 && !s->tx_done; step++) {
            ctl_sent_t what;
            bool el;
            uint8_t p[CTL_DATA_PLAIN_MAX];
            g_now += 500;
            const size_t w = ctl_stream_room(s) < 5000 ? ctl_stream_room(s) : 5000, left = sizeof(big) - in_n, k = w < left ? w : left;
            if (!s->tx_fin && (k || !left)) {
                CHECK(ctl_stream_write(&K, s, g_now, big + in_n, k, in_n + k == sizeof(big)) == CTL_OK);
                in_n += k;
            }
            ctl_conn_tick(&K, g_now);
            const size_t n = ctl_conn_build(&K, g_now, p, sizeof(p), &what, &el);
            if (!n) continue;
            const uint64_t pn = K.next_pn;
            ctl_conn_sent(&K, g_now, pn, n + 32, &what, el);
            if (t_rand() % 100 < 15) continue;
            size_t off = 0;
            ctl_frame_t f;
            while (ctl_frame_next(p, n, &off, &f) == 1) {
                if (f.type != CTL_F_STREAM) continue;
                CHECK(memcmp(big + f.u.stream.off, f.u.stream.data, f.u.stream.len) == 0);
                for (size_t i = 0; i < f.u.stream.len; i++) {
                    have += !there[f.u.stream.off + i];
                    there[f.u.stream.off + i] = true;
                }
                fin |= f.u.stream.fin;
            }
            if (!el || t_rand() % 100 < 15) continue;
            const ctl_ack_t ack = { .largest = pn, .first_len = 1 };
            g_len = ctl_put_ack(g_frame, sizeof(g_frame), &ack);
            CHECK(in() == CTL_OK);
        }
        CHECK(s->tx_done && fin && have == sizeof(big) && P.large == 0);
        conn_end();
    }
}

static void stream_memory(void) {
    conn_new(false, true);
    for (uint32_t i = 0; i < 16; i++) CHECK(in_data(4 * i, 0, NULL, 1, false) == CTL_OK);
    ctl_stream_t *s = ctl_stream_find(&K, 0), *t = ctl_stream_find(&K, 4);
    P.small = CTL_POOL_SMALLS;
    CHECK(ctl_stream_reserve(&K, s, 10) == CTL_ERR_BUSY);
    P.small = 0;
    P.small_peer[3] = CTL_POOL_SMALL_PEER;
    CHECK(ctl_stream_reserve(&K, s, 10) == CTL_ERR_BUSY);
    P.small_peer[3] = 0;
    CHECK(ctl_stream_reserve(&K, s, 10) == CTL_OK && P.small == 1 && P.small_peer[3] == 1);
    ctl_stream_unreserve(&K, s);
    CHECK(P.small == 0 && ctl_stream_reserve(&K, s, CTL_POOL_LARGE_PEER) == CTL_OK && ctl_stream_reserve(&K, t, 5000) == CTL_ERR_BUSY);
    ctl_stream_unreserve(&K, s);
    P.large = CTL_POOL_LARGE - 4999;
    CHECK(ctl_stream_reserve(&K, t, 5000) == CTL_ERR_BUSY);
    P.large = 0;
    conn_end();
    /* the memory of an outgoing transfer grows only when all of it is on its way, for one peer up to 768 KiB, and only while a third of the pool stays free for others */
    static const uint8_t some[4096];
    conn_new(false, true);
    CHECK(in_data(2, 0, NULL, 1, false) == CTL_OK && in_data(6, 0, NULL, 1, false) == CTL_OK && in_max(2, 1u << 30) == CTL_OK);
    s = ctl_stream_find(&K, 2);
    t = ctl_stream_find(&K, 6);
    CHECK(ctl_stream_reserve(&K, s, CTL_BULK_SEND_MEM) == CTL_OK && ctl_stream_write(&K, s, g_now, some, sizeof(some), false) == CTL_OK);
    ctl_stream_more(&K, s);
    CHECK(s->tx_cap == CTL_BULK_SEND_MEM);                               /* (nothing was sent yet) */
    s->tx_sent = s->tx_len;
    P.large = CTL_POOL_LARGE_GROW - CTL_BULK_SEND_MEM + 1;
    ctl_stream_more(&K, s);
    CHECK(s->tx_cap == CTL_BULK_SEND_MEM);
    P.large--;
    ctl_stream_more(&K, s);
    CHECK(s->tx_cap == 2 * CTL_BULK_SEND_MEM && P.large == CTL_POOL_LARGE_GROW && P.large_peer[3] == 2 * CTL_BULK_SEND_MEM && memcmp(s->tx, some, sizeof(some)) == 0);
    P.large = P.large_peer[3];
    CHECK(ctl_stream_reserve(&K, t, CTL_BULK_SEND_MEM) == CTL_OK);
    ctl_stream_more(&K, s);
    CHECK(s->tx_cap == 4 * CTL_BULK_SEND_MEM);
    ctl_stream_more(&K, s);
    CHECK(s->tx_cap == 4 * CTL_BULK_SEND_MEM);                           /* the other transfer of the peer has its part */
    ctl_stream_unreserve(&K, t);
    ctl_stream_more(&K, s);
    ctl_stream_more(&K, s);
    CHECK(s->tx_cap == CTL_BULK_SEND_MAX && P.large == CTL_BULK_SEND_MAX && P.large_peer[3] == CTL_BULK_SEND_MAX);
    CHECK(ctl_stream_reserve(&K, t, 256 * 1024) == CTL_OK);              /* (an answer) */
    ctl_stream_unreserve(&K, t);
    ctl_stream_unreserve(&K, s);
    conn_end();
    /* the starting credit of sessions counts for the peer: 1,280 KiB are 160 sessions of 8 KiB */
    ctl_pool_init(&P, 8, 0);
    unsigned n = 0;
    while (ctl_pool_session(&P, 7)) n++;
    CHECK(n == 160 && !ctl_pool_recv(&P, 7, 1) && ctl_pool_recv(&P, 8, 1));
    ctl_pool_recv_free(&P, 8, 1);
    while (n--) ctl_pool_session_free(&P, 7);
    CHECK(P.recv_peer[7] == 0 && ctl_pool_recv(NULL, 0, UINT32_MAX));
    ctl_pool_recv_free(NULL, 0, 1);
    /* transfers leave room for the sessions of a rekey: 7 x 8 KiB, less those that exist */
    CHECK(!ctl_pool_recv(&P, 9, 1224 * 1024 + 1) && ctl_pool_recv(&P, 9, 1224 * 1024) && !ctl_pool_recv(&P, 9, 1));
    for (n = 0; n < CTL_POOL_PEER_SESSIONS; n++) CHECK(ctl_pool_session(&P, 9) && !ctl_pool_recv(&P, 9, 1));
    CHECK(P.recv_peer[9] == CTL_POOL_RECV_PEER && !ctl_pool_session(&P, 9));
    ctl_pool_session_free(&P, 9);
    CHECK(!ctl_pool_recv(&P, 9, 1) && ctl_pool_session(&P, 9));
    while (n--) ctl_pool_session_free(&P, 9);
    ctl_pool_recv_free(&P, 9, 1224 * 1024);
    CHECK(P.recv_peer[9] == 0 && P.recv_bulk == 0);
    for (unsigned i = 0; i < 3; i++) CHECK(ctl_pool_recv(&P, i, 1024 * 1024));
    CHECK(!ctl_pool_recv(&P, 4, 1024 * 1024) && ctl_pool_recv(&P, 4, 512 * 1024) && !ctl_pool_recv(&P, 5, 1));
    /* the rate of bulk data */
    conn_new(false, true);
    ctl_pool_set_rate(&P, 8 * 120000, g_now);                            /* 120,000 bytes per second */
    CHECK(in_data(2, 0, NULL, 1, false) == CTL_OK);
    s = ctl_stream_find(&K, 2);
    s->tx_limit = K.tx[1].limit = 1 << 20;
    K.cc.cwnd = 1 << 20;
    static uint8_t z[500000];
    CHECK(ctl_stream_reserve(&K, s, sizeof(z)) == CTL_OK && ctl_stream_write(&K, s, g_now, z, sizeof(z), true) == CTL_OK);
    size_t sum = 0;
    const uint64_t t0 = g_now;
    while (g_now < t0 + 2 * CTL_SEC) {
        out(true);
        sum += O.data;
        CHECK(ctl_conn_deadline(&K, g_now) > g_now);
        g_now += 1000;
    }
    CHECK(sum > 235000 && sum < 255000);
    conn_end();
}

static void stream_stall(void) {
    /* half a request: the responder ends it after 30 s (R2) */
    conn_new(false, true);
    CHECK(in_data(0, 0, NULL, 100, false) == CTL_OK);
    CHECK(ctl_conn_deadline(&K, g_now) <= g_now + CTL_STREAM_STALL);
    g_now += CTL_STREAM_STALL - 1;
    ctl_conn_tick(&K, g_now);
    CHECK(!ctl_stream_find(&K, 0)->reset);
    g_now++;
    ctl_conn_tick(&K, g_now);
    out(true);
    CHECK(O.resets[0] == CTL_ST_TIMEOUT + 1 && O.stops[0] == CTL_ST_TIMEOUT + 1);
    /* a bulk stream on which nothing moves */
    CHECK(in_data(2, 0, NULL, 100, false) == CTL_OK);
    g_now += 20 * CTL_SEC;
    ctl_conn_tick(&K, g_now);
    CHECK(in_data(2, 0, NULL, 100, false) == CTL_OK);                    /* the same bytes again are no progress */
    g_now += 10 * CTL_SEC;
    ctl_conn_tick(&K, g_now);
    out(true);
    CHECK(O.resets[2] == CTL_ST_TIMEOUT + 1);
    /* a higher limit from the other side is progress of a bulk stream, the same one again is not (13.4) */
    CHECK(in_data(6, 0, NULL, 100, false) == CTL_OK);
    const uint64_t limit = ctl_stream_find(&K, 6)->tx_limit;
    for (uint64_t i = 1; i <= 3; i++) {
        g_now += 20 * CTL_SEC;
        ctl_conn_tick(&K, g_now);
        CHECK(!ctl_stream_find(&K, 6)->reset && in_max(6, limit + i) == CTL_OK);
    }
    g_now += 20 * CTL_SEC;
    CHECK(in_max(6, limit + 3) == CTL_OK && in_max(6, limit) == CTL_OK && in_ping() == CTL_OK);
    g_now += 10 * CTL_SEC;
    ctl_conn_tick(&K, g_now);
    CHECK(ctl_stream_find(&K, 6)->reset && ctl_stream_find(&K, 6)->reset_code == CTL_ST_TIMEOUT);
    out(true);
    CHECK(O.resets[6] == CTL_ST_TIMEOUT + 1);
    /* for a request it is none */
    CHECK(in_data(8, 0, NULL, 100, false) == CTL_OK);
    g_now += 20 * CTL_SEC;
    CHECK(in_max(8, 1 << 20) == CTL_OK);
    g_now += 10 * CTL_SEC;
    ctl_conn_tick(&K, g_now);
    CHECK(ctl_stream_find(&K, 8)->reset);
    out(true);
    conn_end();
    /* work that waits for nobody: the next call is due now, until the stream is over */
    conn_new(false, true);
    CHECK(in_data(2, 0, NULL, 100, false) == CTL_OK);
    out(true);
    ctl_stream_t *b = ctl_stream_find(&K, 2);
    CHECK(ctl_conn_deadline(&K, g_now) > g_now);
    b->work = true;
    CHECK(ctl_conn_deadline(&K, g_now) == g_now);
    ctl_stream_reset(&K, b, CTL_ST_TIMEOUT);
    out(true);
    CHECK(ctl_conn_deadline(&K, g_now) > g_now);
    conn_end();
    /* a whole request that is being worked on has no such limit */
    conn_new(false, true);
    CHECK(in_data(4, 0, NULL, 100, true) == CTL_OK);
    g_now += 100 * CTL_SEC;
    ctl_conn_tick(&K, g_now);
    ctl_stream_t *s = ctl_stream_find(&K, 4);
    CHECK(s && !s->reset);
    /* an answer that nobody takes */
    CHECK(ctl_stream_reserve(&K, s, 100) == CTL_OK && ctl_stream_write(&K, s, g_now, g_out, 100, true) == CTL_OK);
    out(false);
    for (int i = 0; i < 31; i++) {
        g_now += CTL_SEC;
        ctl_conn_tick(&K, g_now);
    }
    CHECK(s->reset && s->reset_code == CTL_ST_TIMEOUT);
    conn_end();
}

/* ================================================= sessions (5.5, 6.4, 7.4) ================================================= */

static void session_pair(ctl_session_t *a, ctl_session_t *b, unsigned peer, uint64_t now, ctl_pool_t *pool, uint64_t rtt) {
    ctl_traffic_t t;
    ctl_params_t pa, pb;
    t_fill(&t, sizeof(t));
    ctl_params_default(&pa, false, (uint32_t)t_rand() | 1);
    ctl_params_default(&pb, true, (uint32_t)t_rand() | 1);
    CHECK(ctl_session_init(a, true, 0, NULL, &t, &pa, &pb, now, rtt, 1000) == CTL_OK && ctl_session_init(b, false, peer, pool, &t, &pb, &pa, now, rtt, 1000) == CTL_OK);
    a->remote = b->local = (ctl_addr_t){ .family = 4, .addr = { 192, 0, 2, 1 }, .port = 953 };
    b->remote = a->local = (ctl_addr_t){ .family = 6, .addr = { 0x20, 0x01, 0x0d, 0xb8, 1 }, .port = 40000 };
}

static void sessions(void) {
    static ctl_session_t a, b;
    uint8_t d[CTL_DGRAM_MAX], e[CTL_DGRAM_MAX];
    uint64_t now = 77 * CTL_SEC;
    ctl_pool_init(&P, 1000000000, now);
    session_pair(&a, &b, 5, now, &P, 10000);
    CHECK(P.recv_peer[5] == 8192 && a.state == CTL_S_CONFIRMED && b.state == CTL_S_UNCONFIRMED);
    b.conn.want_ping = true;
    CHECK(ctl_session_tx(C, &b, now, d) == 0 && !ctl_session_expired(&b, now + CTL_UNCONFIRMED_TTL - 1) && ctl_session_expired(&b, now + CTL_UNCONFIRMED_TTL));
    a.conn.want_ping = true;
    size_t n = ctl_session_tx(C, &a, now, d);
    CHECK(n == 16 + 4 + 16);
    ctl_addr_t other = b.remote;
    other.port++;
    CHECK(ctl_session_rx(C, &b, now, &other, d, n) == CTL_RX_DROP && ctl_session_rx(C, &b, now, &b.remote, d, n - 1) == CTL_RX_DROP && b.state == CTL_S_UNCONFIRMED);
    for (size_t i = 0; i < n; i++) {
        memcpy(e, d, n);
        e[i] ^= 1;
        CHECK(ctl_session_rx(C, &b, now, &b.remote, e, n) == CTL_RX_DROP);
    }
    CHECK(b.auth_failures > 0 && b.rx_count == 0);
    CHECK(ctl_session_rx(C, &b, now, &b.remote, d, n) == CTL_RX_CONFIRMED && b.rx_count == 1 && ctl_session_rx(C, &b, now, &b.remote, d, n) == CTL_RX_DROP);
    a.conn.want_ping = true;
    n = ctl_session_tx(C, &a, now, d);
    CHECK(ctl_session_rx(C, &b, now, &b.remote, d, n) == CTL_RX_OK);
    /* the budget for packets that are not authentic: 200 at once; the session stays */
    memcpy(e, d, n);
    ctl_put64(e + 8, 1000);
    const uint64_t f0 = b.auth_failures;
    for (int i = 0; i < 400; i++) CHECK(ctl_session_rx(C, &b, now, &b.remote, e, n) == CTL_RX_DROP);
    CHECK(b.auth_failures - f0 <= 200 && b.auth_failures == 200);
    a.conn.want_ping = true;
    n = ctl_session_tx(C, &a, now, d);
    CHECK(ctl_session_rx(C, &b, now, &b.remote, d, n) == CTL_RX_DROP && ctl_session_rx(C, &b, now + 10000, &b.remote, d, n) == CTL_RX_OK);
    /* ages */
    CHECK(!ctl_session_rekey_due(&a, now + CTL_REKEY_AGE - 1) && ctl_session_rekey_due(&a, now + CTL_REKEY_AGE));
    CHECK(!ctl_session_expired(&b, now + CTL_IDLE_TTL) && ctl_session_expired(&b, now + CTL_IDLE_TTL + 10000));
    b.last_rx = now + CTL_MAX_AGE;
    CHECK(!ctl_session_expired(&b, now + CTL_MAX_AGE - 1) && ctl_session_expired(&b, now + CTL_MAX_AGE));
    b.die_at = now + 5;
    CHECK(ctl_session_expired(&b, now + 5));
    b.die_at = 0;
    a.rx_count = CTL_REKEY_PACKETS;
    CHECK(ctl_session_rekey_due(&a, now));
    /* 2^23 packets: the last one is a CLOSE, and no nonce is used twice */
    a.tx_pn = CTL_MAX_PACKETS - 2;
    CHECK(ctl_session_rekey_due(&a, now));
    a.conn.want_ping = true;
    CHECK(ctl_session_tx(C, &a, now, d) > 0 && a.tx_pn == CTL_MAX_PACKETS - 1);
    n = ctl_session_tx(C, &a, now, d);
    CHECK(n > 0 && a.tx_pn == CTL_MAX_PACKETS && ctl_session_tx(C, &a, now, e) == 0 && ctl_session_expired(&a, now));
    CHECK(ctl_session_rx(C, &b, now + 20000, &b.remote, d, n) == CTL_RX_END && b.conn.peer_close_code == CTL_CLOSE_LIMIT && ctl_session_expired(&b, now));
    ctl_session_free(&a);
    ctl_session_free(&b);
    CHECK(P.recv_peer[5] == 0 && ctl_is_zero(a.tx_key, 32) && ctl_is_zero(b.exp, 48));
    /* 2^36 failures (6.4) */
    session_pair(&a, &b, 5, now, &P, 10000);
    a.conn.want_ping = true;
    n = ctl_session_tx(C, &a, now, d);
    CHECK(ctl_session_rx(C, &b, now, &b.remote, d, n) == CTL_RX_CONFIRMED);
    b.auth_failures = CTL_MAX_AUTH_FAIL - 1;
    ctl_put64(d + 8, 9);
    CHECK(ctl_session_rx(C, &b, now, &b.remote, d, n) == CTL_RX_END && !ctl_session_expired(&b, now));
    n = ctl_session_tx(C, &b, now, d);
    CHECK(n > 0 && ctl_session_expired(&b, now) && ctl_session_rx(C, &a, now, &a.remote, d, n) == CTL_RX_END && a.conn.peer_close_code == CTL_CLOSE_LIMIT);
    ctl_session_free(&a);
    ctl_session_free(&b);
    /* no memory for its starting credit */
    ctl_traffic_t t = { .exp = { 1 } };
    ctl_params_t pa, pb;
    ctl_params_default(&pa, false, 1);
    ctl_params_default(&pb, true, 2);
    P.recv_peer[5] = CTL_POOL_RECV_PEER;
    CHECK(ctl_session_init(&b, false, 5, &P, &t, &pb, &pa, now, 0, 1000) == CTL_ERR_LIMIT);
}

static ctl_session_t *table_session(ctl_pool_t *pool, unsigned peer, uint64_t now, ctl_state_t st) {
    static ctl_session_t a;
    ctl_session_t *b = calloc(1, sizeof(*b));
    CHECK(b);
    session_pair(&a, b, peer, now, pool, 0);
    ctl_session_free(&a);
    b->state = st;
    b->last_used = now;
    b->locator = (int)peer * 2;
    return b;
}

static void session_table(void) {
    static ctl_sesstab_t t;
    int r, at;
    ctl_pool_init(&P, 1000, 0);
    /* 12 peers with 4 sessions each fill the 48 places for everybody */
    for (unsigned p = 0; p < 12; p++) for (unsigned i = 0; i < 4; i++) {
        CHECK((at = ctl_sesstab_plan(&t, p, &r)) >= 0 && r == -1);
        ctl_sesstab_put(&t, at, r, table_session(&P, p, 100 + p * 10 + i, CTL_S_CONFIRMED));
    }
    CHECK(ctl_sesstab_plan(&t, 0, &r) == CTL_ERR_LIMIT && t.full == 1);  /* peer 0 has sessions: none of the last 16 */
    CHECK((at = ctl_sesstab_plan(&t, 20, &r)) >= 0 && r == -1);
    ctl_sesstab_put(&t, at, r, table_session(&P, 20, 1, CTL_S_UNCONFIRMED));
    CHECK((at = ctl_sesstab_plan(&t, 20, &r)) >= 0 && r == at);          /* its own unconfirmed one is replaced */
    ctl_sesstab_put(&t, at, r, table_session(&P, 20, 2, CTL_S_UNCONFIRMED));
    CHECK(ctl_sesstab_count(&t, 20, 0) == 1 && ctl_sesstab_count(&t, -1, 0) == 49);
    for (unsigned p = 21; p < 36; p++) {
        CHECK((at = ctl_sesstab_plan(&t, p, &r)) >= 0 && r == -1);
        ctl_sesstab_put(&t, at, r, table_session(&P, p, 1, CTL_S_CONFIRMED));
    }
    CHECK(ctl_sesstab_count(&t, -1, 0) == 64 && ctl_sesstab_plan(&t, 40, &r) == CTL_ERR_LIMIT && r == -1);      /* nobody is pushed out */
    ctl_session_t *s = t.s[at];
    CHECK(ctl_sesstab_find(&t, s->my_index) == s && ctl_sesstab_find(&t, 0) == NULL);
    CHECK(ctl_sesstab_drop_all(&t, 3, 7, NULL) == 0 && ctl_sesstab_drop_all(&t, 3, 6, NULL) == 4 && ctl_sesstab_drop_all(&t, 4, -1, NULL) == 4);
    /* the fifth confirmed one: the one that was used the longest ago goes, never the new one */
    CHECK((at = ctl_sesstab_plan(&t, 0, &r)) == CTL_ERR_LIMIT);
    CHECK(ctl_sesstab_drop_all(&t, 5, -1, NULL) == 4 && ctl_sesstab_drop_all(&t, 6, -1, NULL) == 4 && ctl_sesstab_drop_all(&t, 7, -1, NULL) == 4);
    CHECK((at = ctl_sesstab_plan(&t, 0, &r)) >= 0 && r == -1);
    s = table_session(&P, 0, 5, CTL_S_CONFIRMED);
    ctl_sesstab_put(&t, at, r, s);
    ctl_sesstab_confirmed(&t, s);
    CHECK(ctl_sesstab_count(&t, 0, CTL_S_CONFIRMED) == 4 && t.s[at] == s);
    for (int i = 0; i < CTL_SESSIONS; i++) CHECK(!t.s[i] || t.s[i]->peer != 0 || t.s[i]->last_used != 100);
    ctl_sesstab_confirmed(&t, s);
    CHECK(ctl_sesstab_count(&t, 0, 0) == 4);
    /* two unconfirmed ones at most, the older one is replaced */
    for (uint64_t i = 0; i < 2; i++) {
        CHECK((at = ctl_sesstab_plan(&t, 50, &r)) >= 0 && r == -1);
        ctl_sesstab_put(&t, at, r, table_session(&P, 50, 10 + i, CTL_S_UNCONFIRMED));
    }
    CHECK((at = ctl_sesstab_plan(&t, 50, &r)) >= 0 && r == at && t.s[r]->created == 10);
    CHECK(ctl_sesstab_drop_all(&t, 0, -1, s) == 3 && ctl_sesstab_count(&t, 0, 0) == 1);
    ctl_sesstab_drop_all(&t, -1, -1, NULL);
    ctl_sesstab_drop(&t, 0);
    CHECK(ctl_sesstab_count(&t, -1, 0) == 0 && ctl_is_zero((uint8_t *)P.recv_peer, sizeof(P.recv_peer)));
}

/* ================================================= two sessions and a network between them ================================================= */

typedef struct {
    uint64_t at;
    bool to_b;
    size_t len;
    uint8_t d[CTL_DGRAM_MAX];
} pkt_t;

#define NQ 6000
static struct {
    ctl_session_t a, b;
    uint64_t now;
    unsigned loss, dup;                          /* per 1,000 */
    uint64_t delay, jitter;
    bool cut_a, cut_b;                           /* nothing arrives there */
    ctl_rx_t end_a, end_b;
    pkt_t q[NQ];
    unsigned nq;
    void (*hook)(void);
    uint32_t rights;
    ctl_peer_budget_t bud;
    /* what the operations do */
    unsigned execs;
    bool hold;
    ctl_call_t *held[64];
    unsigned nheld;
    size_t answer;                               /* TEXT of this length; 0: the ZONE of the request */
    bool progress;
} N;
static ctl_rpc_t R;

static void n_exec(void *arg, ctl_call_t *k, ctl_now_t now, const uint8_t *body, size_t len) {
    static uint8_t t[CTL_RPC_RESP_MAX], x[CTL_RPC_RESP_MAX];
    size_t o = 0;
    ctl_tlv_t z;
    CHECK(arg == &N);
    N.execs++;
    if (N.progress) ctl_rpc_progress(&R, k, now.mono);
    if (N.hold) {
        CHECK(N.nheld < 64);
        N.held[N.nheld++] = k;
        return;
    }
    if (N.answer) {
        memset(x, 'x', N.answer);
        CHECK(ctl_tlv_put(t, sizeof(t), &o, CTL_T_TEXT, x, N.answer) == CTL_OK);
    } else if (ctl_tlv_find(body, len, CTL_T_ZONE, &z)) {
        CHECK(ctl_tlv_put(t, sizeof(t), &o, CTL_T_TEXT, z.val, z.len) == CTL_OK);
    }
    ctl_rpc_finish(&R, k, now.mono, CTL_ST_OK, t, o);
    ctl_rpc_finish(&R, k, now.mono, CTL_ST_FAILED, NULL, 0);             /* a second end has no effect */
}

static ctl_now_t both(uint64_t mono) { return (ctl_now_t){ mono, mono + 1700000000 * CTL_SEC }; }

static void net_new(uint64_t bulk_bits, unsigned loss, uint64_t delay, uint64_t jitter) {
    memset(&N, 0, sizeof(N));
    N.now = 500 * CTL_SEC;
    N.loss = loss;
    N.dup = loss / 2;
    N.delay = delay;
    N.jitter = jitter;
    N.rights = CTL_R_ALL;
    ctl_pool_init(&P, bulk_bits, N.now);
    ctl_peer_budget_init(&N.bud, N.now);
    CHECK(ctl_rpc_init(&R, C, n_exec, &N) == CTL_OK);
    session_pair(&N.a, &N.b, 3, N.now, &P, 2 * delay + 1000);
    ctl_rpc_attach(&R, &N.b);
    N.a.conn.want_ping = true;
}

static void net_end(void) {
    ctl_session_free(&N.a);
    ctl_session_free(&N.b);
    for (int i = 0; i < CTL_CALLS; i++) CHECK(!R.call[i].used || R.call[i].running);
    ctl_rpc_free(&R);
    CHECK(P.small == 0 && P.large == 0 && P.recv_bulk == 0 && ctl_is_zero((uint8_t *)P.recv_peer, sizeof(P.recv_peer)) && ctl_is_zero(P.small_peer, sizeof(P.small_peer))
          && ctl_is_zero((uint8_t *)P.large_peer, sizeof(P.large_peer)));
}

static void net_put(bool to_b, const uint8_t *d, size_t len) {
    for (int copy = 0; copy < 2; copy++) {
        if (copy && t_rand() % 1000 >= N.dup) return;
        if (t_rand() % 1000 < N.loss || (to_b ? N.cut_b : N.cut_a) || N.nq == NQ) continue;
        pkt_t *p = &N.q[N.nq++];
        p->at = N.now + N.delay + (N.jitter ? t_rand() % N.jitter : 0);
        p->to_b = to_b;
        p->len = len;
        memcpy(p->d, d, len);
    }
}

static void net_flush(void) {
    uint8_t d[CTL_DGRAM_MAX];
    size_t n;
    while ((n = ctl_session_tx(C, &N.a, N.now, d)) > 0) net_put(true, d, n);
    while ((n = ctl_session_tx(C, &N.b, N.now, d)) > 0) net_put(false, d, n);
}

static void net_step(void) {
    for (unsigned i = 0; i < N.nq;) {
        if (N.q[i].at > N.now) {
            i++;
            continue;
        }
        static pkt_t p;
        p = N.q[i];
        memmove(&N.q[i], &N.q[i + 1], (N.nq - i - 1) * sizeof(p));
        N.nq--;
        const ctl_rx_t r = p.to_b ? ctl_session_rx(C, &N.b, N.now, &N.b.remote, p.d, p.len) : ctl_session_rx(C, &N.a, N.now, &N.a.remote, p.d, p.len);
        if (r == CTL_RX_END) *(p.to_b ? &N.end_b : &N.end_a) = r;
        if (N.hook) N.hook();
    }
    ctl_conn_tick(&N.a.conn, N.now);
    ctl_conn_tick(&N.b.conn, N.now);
    ctl_rpc_serve(&R, &N.b, &N.bud, N.rights, both(N.now));
    ctl_rpc_tick(&R, both(N.now));
    if (N.hook) N.hook();
    net_flush();
    N.now += CTL_MSEC;
}

static void net_run(uint64_t us) { for (uint64_t t = 0; t < us; t += CTL_MSEC) net_step(); }

/* ================================================= RPC (12) ================================================= */

static uint8_t g_body[CTL_RPC_RESP_MAX];
static size_t g_body_len;

/* the next answer on the stream, within 20 s: its status; 0xffff and *code: an error; 0xfffe: none */
static uint16_t answer_next(uint32_t st, uint16_t *code, bool *more) {
    ctl_env_t e;
    const uint8_t *b;
    for (int i = 0; i < 20000; i++) {
        const int r = ctl_rpc_recv(&N.a.conn, st, &e, &b, code);
        if (r < 0) return 0xffff;
        if (r == 1) {
            memcpy(g_body, b, g_body_len = e.body_len);
            if (more) *more = e.flags & CTL_RPC_MORE;
            ctl_rpc_recv_done(&N.a.conn, st, &e);
            net_run(2 * CTL_MSEC);
            return e.status;
        }
        net_step();
    }
    return 0xfffe;
}

static uint32_t ask(uint16_t op, const uint8_t id[16], uint32_t ms, const uint8_t *tlv, size_t len) {
    uint32_t st;
    CHECK(ctl_rpc_send(&N.a.conn, N.now, op, id, ms, tlv, len, &st) == CTL_OK);
    return st;
}

static uint16_t call_id(uint16_t op, const uint8_t id[16], const uint8_t *tlv, size_t len) {
    uint16_t code;
    return answer_next(ask(op, id, 5000, tlv, len), &code, NULL);
}

static uint16_t call(uint16_t op, const uint8_t *tlv, size_t len) {
    uint8_t id[16];
    t_fill(id, 16);
    return call_id(op, id, tlv, len);
}

static size_t zone(uint8_t *t, const char *z) {
    size_t o = 0;
    CHECK(ctl_tlv_put(t, 200, &o, CTL_T_ZONE, z, strlen(z)) == CTL_OK);
    return o;
}

static void rpc_tables(void) {
    static const char *const NAMES[] = { "read", "reload", "reload-zone", "reconfig", "notify", "retransfer", "rollback", "bulk-get" };
    uint32_t all = 0;
    for (unsigned i = 0; i < 8; i++) {
        CHECK(ctl_right_from_name(NAMES[i]) == 1u << i && strcmp(ctl_right_name(1u << i), NAMES[i]) == 0);
        all |= 1u << i;
    }
    CHECK(all == CTL_R_ALL && !ctl_right_from_name("stop") && !ctl_right_from_name("") && !ctl_right_name(3) && !ctl_right_name(0) && !ctl_right_name(256) && !ctl_right_from_name("bulk-put"));
    static const struct { uint16_t op; const char *name; uint8_t right; bool changes; } WANT[] = {
        { 0x0001, "hello", 0, false }, { 0x0002, "result", 0, false }, { 0x0101, "status", 1, false }, { 0x0109, "plugins", 1, false }, { 0x010a, "replstatus", 1, false },
        { 0x0201, "reload", 2, true }, { 0x0202, "reload-zone", 4, true }, { 0x0203, "reconfig", 8, true }, { 0x0204, "notify", 16, true },
        { 0x0205, "retransfer", 32, true }, { 0x0206, "rollback", 64, true }, { 0x0301, "key-rotate", 0, true }, { 0x0303, "enroll-confirm", 0, false },
        { 0x0401, "repl-head", 128, false }, { 0x0402, "repl-changes", 128, false }, { 0x0403, "repl-plan", 128, false }, { 0x0404, "repl-buckets", 128, false },
        { 0x0405, "repl-expire", 128, false }
    };
    for (unsigned i = 0; i < sizeof(WANT) / sizeof(WANT[0]); i++) {
        const ctl_op_t *o = ctl_op_find(WANT[i].op);
        CHECK(o && o == ctl_op_by_name(WANT[i].name) && o->right == WANT[i].right && !!(o->flags & CTL_OPF_CHANGES) == WANT[i].changes);
    }
    static const char *const NEVER[] = { "stop", "allow-update", "remote", "log-level", "" };      /* 12.3: only local */
    for (unsigned i = 0; i < 5; i++) CHECK(!ctl_op_by_name(NEVER[i]));
    CHECK(!ctl_op_find(0) && !ctl_op_find(0x0400) && !ctl_op_find(0x0406) && !ctl_op_find(0x010b));
    /* only TEXT is cut, between two characters (12.5) */
    uint8_t in[1000], o[CTL_IDEM_RESULT];
    char text[400];
    for (size_t k = 0; k < sizeof(text); k += 2) memcpy(text + k, "\xc3\xa9", 2);
    for (size_t shift = 0; shift < 2; shift++) {
        size_t n = 0, off = 0;
        ctl_tlv_t t;
        if (shift) text[0] = 'x', text[1] = 'y', memmove(text + 1, text + 2, sizeof(text) - 2);
        CHECK(ctl_tlv_put(in, sizeof(in), &n, CTL_T_NEW_LOCATOR, text, 16) == CTL_OK && ctl_tlv_put(in, sizeof(in), &n, CTL_T_TEXT, text, 398 - shift) == CTL_OK && ctl_tlv_put(in, sizeof(in), &n, CTL_T_DETAIL_CODE, "abc", 3) == CTL_OK);
        const size_t m = ctl_rpc_shorten(in, n, o);
        CHECK(m <= 176 && m >= 174 && ctl_tlv_next(o, m, &off, &t) == 1 && t.len == 16 && ctl_tlv_next(o, m, &off, &t) == 1 && t.tag == CTL_T_TEXT && (t.len + shift) % 2 == 0);
        CHECK(memcmp(t.val, text, t.len) == 0 && ctl_tlv_next(o, m, &off, &t) == 1 && t.len == 3 && ctl_tlv_next(o, m, &off, &t) == 0);
        CHECK(ctl_rpc_shorten(o, m, in) == m && memcmp(in, o, m) == 0);  /* what fits stays as it is */
    }
    size_t n = 0;
    CHECK(ctl_tlv_put(in, sizeof(in), &n, CTL_T_DETAIL_CODE, text, 171) == CTL_OK && ctl_rpc_shorten(in, n, o) == 0);
    n = 0;
    CHECK(ctl_tlv_put(in, sizeof(in), &n, CTL_T_DETAIL_CODE, text, 168) == CTL_OK && ctl_tlv_put(in, sizeof(in), &n, CTL_T_TEXT, "abc", 3) == CTL_OK && ctl_rpc_shorten(in, n, o) == 174);
    /* more than an entry holds without any TEXT: DETAIL_CODE and NEW_LOCATOR stay whole, TEXT gets the rest */
    size_t off = 0;
    ctl_tlv_t t;
    n = 0;
    CHECK(ctl_tlv_put(in, sizeof(in), &n, CTL_T_NAMED_TEXT, text, 150) == CTL_OK && ctl_tlv_put(in, sizeof(in), &n, CTL_T_TEXT, text + 1, 300) == CTL_OK
          && ctl_tlv_put(in, sizeof(in), &n, CTL_T_DETAIL_CODE, text, 40) == CTL_OK && ctl_tlv_put(in, sizeof(in), &n, CTL_T_NEW_LOCATOR, text, 16) == CTL_OK);
    const size_t m = ctl_rpc_shorten(in, n, o);
    CHECK(m == 176 && ctl_tlv_next(o, m, &off, &t) == 1 && t.tag == CTL_T_TEXT && t.len == 102 && memcmp(t.val, text + 1, 102) == 0);
    CHECK(ctl_tlv_next(o, m, &off, &t) == 1 && t.tag == CTL_T_DETAIL_CODE && t.len == 40 && ctl_tlv_next(o, m, &off, &t) == 1 && t.tag == CTL_T_NEW_LOCATOR && t.len == 16 && off == m);
}

/* what a client accepts as the last answer of a stream (12.2) */
static void rpc_answer_end(void) {
    static const uint8_t ID[CTL_REQID_LEN] = { 1 };
    uint8_t m[3 * CTL_ENV_LEN + 1] = { 0 };
    ctl_env_t e = { .kind = CTL_RPC_RESPONSE, .op = CTL_OP_STATUS }, got;
    const uint8_t *b;
    uint16_t code;
    uint32_t st;
    memcpy(e.request_id, ID, sizeof(ID));
    conn_new(true, false);
    for (int k = 0; k < 5; k++) {
        CHECK(ctl_rpc_send(&K, g_now, CTL_OP_STATUS, ID, 5000, NULL, 0, &st) == CTL_OK);
        out(true);
        e.flags = k == 4 ? CTL_RPC_MORE : 0;
        ctl_env_put(m, &e);
        if (k == 0) {                                                    /* a byte behind it, with the FIN and before it */
            CHECK(in_data(st, 0, m, CTL_ENV_LEN + 1, true) == CTL_OK && ctl_rpc_recv(&K, st, &got, &b, &code) == CTL_ERR && code == CTL_ST_BAD_REQUEST);
        } else if (k == 1) {
            CHECK(in_data(st, 0, m, CTL_ENV_LEN + 1, false) == CTL_OK && ctl_rpc_recv(&K, st, &got, &b, &code) == CTL_ERR && code == CTL_ST_BAD_REQUEST);
        } else if (k == 2) {                                             /* a second answer */
            memcpy(m + CTL_ENV_LEN, m, CTL_ENV_LEN);
            CHECK(in_data(st, 0, m, 2 * CTL_ENV_LEN, true) == CTL_OK && ctl_rpc_recv(&K, st, &got, &b, &code) == CTL_ERR);
        } else if (k == 3) {                                             /* the FIN comes later: not before it */
            CHECK(in_data(st, 0, m, CTL_ENV_LEN, false) == CTL_OK && ctl_rpc_recv(&K, st, &got, &b, &code) == 0 && ctl_rpc_recv(&K, st, &got, &b, &code) == 0);
            CHECK(in_data(st, CTL_ENV_LEN, NULL, 0, true) == CTL_OK && ctl_rpc_recv(&K, st, &got, &b, &code) == 1 && code == CTL_ST_OK);
        } else {                                                         /* after one with MORE there is another */
            e.flags = 0;
            ctl_env_put(m + CTL_ENV_LEN, &e);
            CHECK(in_data(st, 0, m, 2 * CTL_ENV_LEN, true) == CTL_OK && ctl_rpc_recv(&K, st, &got, &b, &code) == 1 && (got.flags & CTL_RPC_MORE));
            ctl_rpc_recv_done(&K, st, &got);
            CHECK(ctl_rpc_recv(&K, st, &got, &b, &code) == 1 && !(got.flags & CTL_RPC_MORE));
            ctl_rpc_recv_done(&K, st, &got);
        }
    }
    conn_end();
}

static void rpc_answers(void) {
    uint8_t t[300];
    uint16_t code;
    size_t n = zone(t, "example.test");
    net_new(1000000000, 0, 500, 0);
    CHECK(call(CTL_OP_ZONESTATUS, t, n) == CTL_ST_OK && g_body_len == 18 && memcmp(g_body + 6, "example.test", 12) == 0 && N.execs == 1);
    CHECK(call(0x0999, NULL, 0) == CTL_ST_UNKNOWN_OP && call(CTL_OP_ENROLL_CONFIRM, NULL, 0) == CTL_ST_DENIED);
    N.rights = CTL_R_ALL & ~CTL_R_READ;
    CHECK(call(CTL_OP_STATUS, NULL, 0) == CTL_ST_DENIED);
    N.rights = CTL_R_ALL;
    t[1] = 0xff;                                                         /* a tag above 0x8000 that is not known */
    CHECK(call(CTL_OP_ZONESTATUS, t, n) == CTL_ST_BAD_REQUEST && N.execs == 1);
    /* sizes: 256 KiB, and an answer that is larger than its operation may give */
    N.answer = 256 * 1024 - 40 - 6;
    CHECK(call(CTL_OP_OBSPAGE, NULL, 0) == CTL_ST_OK && g_body_len == N.answer + 6 && g_body[g_body_len - 1] == 'x');
    N.answer++;
    CHECK(call(CTL_OP_OBSPAGE, NULL, 0) == CTL_ST_TOO_LARGE && g_body_len == 0);
    N.answer = 0;
    /* IN_PROGRESS with MORE, then the answer */
    N.progress = true;
    uint8_t id[16] = { 1 };
    bool more = false;
    const uint32_t st = ask(CTL_OP_STATUS, id, 5000, NULL, 0);
    CHECK(answer_next(st, &code, &more) == CTL_ST_IN_PROGRESS && more && answer_next(st, &code, &more) == CTL_ST_OK && !more);
    N.progress = false;
    /* the largest request, twice, needs the credit back */
    static uint8_t big[CTL_RPC_REQ_MAX];
    size_t o = 0;
    CHECK(ctl_tlv_put(big, sizeof(big), &o, CTL_T_TEXT, g_body, CTL_RPC_REQ_MAX - 40 - 6) == CTL_OK && o == CTL_RPC_REQ_MAX - 40);
    CHECK(call(CTL_OP_STATUS, big, o) == CTL_ST_OK && call(CTL_OP_STATUS, big, o) == CTL_ST_OK);
    uint32_t x;
    CHECK(ctl_rpc_send(&N.a.conn, N.now, 1, id, 5000, big, o + 1, &x) == CTL_ERR && ctl_rpc_send(&N.a.conn, N.now, 1, id, 999, NULL, 0, &x) == CTL_ERR
          && ctl_rpc_send(&N.a.conn, N.now, 1, id, 600001, NULL, 0, &x) == CTL_ERR);
    /* a request that is none: RESET_STREAM with BAD_REQUEST */
    for (int k = 0; k < 4; k++) {
        ctl_stream_t *s = ctl_stream_open(&N.a.conn, N.now, false);
        uint8_t env[CTL_ENV_LEN + 10] = { 0 };
        ctl_env_t e = { .kind = k == 1 ? CTL_RPC_RESPONSE : CTL_RPC_REQUEST, .op = 1, .deadline_ms = 1000, .body_len = 0 };
        ctl_env_put(env, &e);
        if (k == 2) env[1] = 2;
        CHECK(s && ctl_stream_reserve(&N.a.conn, s, 100) == CTL_OK);
        if (k == 3) env[11] = 0;
        CHECK(ctl_stream_write(&N.a.conn, s, N.now, env, CTL_ENV_LEN, true) == CTL_OK);
        const uint32_t sid = s->id;
        if (k == 0) s->tx[8 + 3] = 10;                                   /* body_len says more than there is; the gate would wait for it */
        if (k == 0) s->tx_gate = CTL_ENV_LEN, N.a.conn.tx[0].used += CTL_ENV_LEN;
        const uint16_t got = answer_next(sid, &code, NULL);
        CHECK(k == 3 ? got == CTL_ST_OK : got == 0xffff && code == CTL_ST_BAD_REQUEST);
    }
    CHECK(call(CTL_OP_STATUS, NULL, 0) == CTL_ST_OK && answer_next(9999, &code, NULL) == 0xffff);
    ctl_rpc_recv_done(&N.a.conn, 9999, NULL);
    /* 16 streams of this side at most */
    N.hold = true;
    for (int i = 0; i < 16; i++) ask(CTL_OP_STATUS, (uint8_t[16]){ (uint8_t)i, 7 }, 5000, NULL, 0);
    CHECK(ctl_rpc_send(&N.a.conn, N.now, CTL_OP_STATUS, id, 5000, NULL, 0, &x) == CTL_ERR_BUSY);
    net_run(50 * CTL_MSEC);
    CHECK(N.nheld == 8 && ctl_rpc_in_progress(&R, 3) == 8);              /* 8 run, 8 were BUSY */
    for (unsigned i = 0; i < N.nheld; i++) ctl_rpc_finish(&R, N.held[i], N.now, CTL_ST_OK, NULL, 0);
    net_run(50 * CTL_MSEC);
    CHECK(ctl_rpc_in_progress(&R, 3) == 0 && R.backend == 0);
    net_end();
    /* 100 requests at once, then 20 per second */
    net_new(1000000000, 0, 500, 0);
    unsigned busy = 0;
    ctl_peer_budget_init(&N.bud, N.now);
    N.bud.rpc.level = 0;
    busy += call(CTL_OP_STATUS, NULL, 0) == CTL_ST_BUSY;
    CHECK(busy == 1);
    net_end();
}

static void rpc_idempotence(void) {
    uint8_t t[300], id[16], q[40];
    size_t n = zone(t, "example.test"), o = 0;
    net_new(1000000000, 0, 500, 0);
    t_fill(id, 16);
    CHECK(ctl_tlv_put(q, sizeof(q), &o, CTL_T_QUERY_REQUEST_ID, id, 16) == CTL_OK);
    CHECK(call(CTL_OP_RESULT, q, o) == CTL_ST_NOT_FOUND && call(CTL_OP_RESULT, NULL, 0) == CTL_ST_BAD_REQUEST);
    CHECK(call_id(CTL_OP_RELOAD_ZONE, id, t, n) == CTL_ST_OK && g_body_len == 18 && N.execs == 1);
    CHECK(call_id(CTL_OP_RELOAD_ZONE, id, t, n) == CTL_ST_OK && g_body_len == 18 && N.execs == 1);      /* the stored answer */
    CHECK(call(CTL_OP_RESULT, q, o) == CTL_ST_OK && g_body_len == 18);
    CHECK(call_id(CTL_OP_RELOAD_ZONE, id, t, n - 0) == CTL_ST_OK && call_id(CTL_OP_NOTIFY, id, t, n) == CTL_ST_BAD_REQUEST);
    size_t m = zone(t + 100, "other.test");
    CHECK(call_id(CTL_OP_RELOAD_ZONE, id, t + 100, m) == CTL_ST_BAD_REQUEST && N.execs == 1);
    /* IF_INSTANCE is not part of the comparison, and another instance refuses */
    uint8_t u[300];
    size_t k = 0;
    CHECK(ctl_tlv_put(u, sizeof(u), &k, CTL_T_IF_INSTANCE, R.instance, 16) == CTL_OK);
    memcpy(u + k, t, n);
    CHECK(call_id(CTL_OP_RELOAD_ZONE, id, u, k + n) == CTL_ST_OK && N.execs == 1);
    u[8] ^= 1;
    CHECK(call_id(CTL_OP_RELOAD_ZONE, id, u, k + n) == CTL_ST_INSTANCE_CHANGED && N.execs == 1);
    /* a read is not remembered */
    CHECK(call_id(CTL_OP_STATUS, id, NULL, 0) == CTL_ST_OK && call_id(CTL_OP_STATUS, id, NULL, 0) == CTL_ST_OK && N.execs == 3);
    /* 10 minutes after the end it is forgotten */
    N.now += CTL_IDEM_LIFE;
    ctl_peer_budget_init(&N.bud, N.now);
    CHECK(call(CTL_OP_RESULT, q, o) == CTL_ST_NOT_FOUND && call_id(CTL_OP_RELOAD_ZONE, id, t, n) == CTL_ST_OK && N.execs == 4);
    /* while it runs */
    N.hold = true;
    t_fill(id, 16);
    memcpy(q + 6, id, 16);
    const uint32_t st = ask(CTL_OP_RELOAD_ZONE, id, 5000, t, n);
    net_run(10 * CTL_MSEC);
    CHECK(call_id(CTL_OP_RELOAD_ZONE, id, t, n) == CTL_ST_IN_PROGRESS && call(CTL_OP_RESULT, q, o) == CTL_ST_IN_PROGRESS && N.nheld == 1);
    /* a long TEXT: the first answer is cut like the stored one */
    uint8_t w[600];
    size_t wl = 0;
    CHECK(ctl_tlv_put(w, sizeof(w), &wl, CTL_T_TEXT, g_out, 500) == CTL_OK);
    ctl_rpc_finish(&R, N.held[0], N.now, CTL_ST_FAILED, w, wl);
    uint16_t code;
    CHECK(answer_next(st, &code, NULL) == CTL_ST_FAILED && g_body_len <= 176);
    const size_t first = g_body_len;
    CHECK(call(CTL_OP_RESULT, q, o) == CTL_ST_FAILED && g_body_len == first);
    /* one RELOAD at a time */
    N.nheld = 0;
    t_fill(id, 16);
    const uint32_t r1 = ask(CTL_OP_RELOAD, id, 5000, NULL, 0);
    net_run(10 * CTL_MSEC);
    CHECK(call(CTL_OP_RELOAD, NULL, 0) == CTL_ST_BUSY && call(CTL_OP_RECONFIG, NULL, 0) == CTL_ST_BUSY && N.nheld == 1);
    ctl_rpc_finish(&R, N.held[0], N.now, CTL_ST_OK, NULL, 0);
    CHECK(answer_next(r1, &code, NULL) == CTL_ST_OK);
    N.hold = false;
    CHECK(call(CTL_OP_RELOAD, NULL, 0) == CTL_ST_OK);
    /* 64 entries: only one whose answer has arrived makes room, the oldest first */
    ctl_rpc_forget_peer(&R, 3);
    uint8_t ids[70][16];
    t_fill(ids, sizeof(ids));
    for (int i = 0; i < 64; i++) {
        ctl_peer_budget_init(&N.bud, N.now);
        CHECK(call_id(CTL_OP_NOTIFY, ids[i], t, n) == CTL_ST_OK);
    }
    for (int i = 0; i < 64; i++) CHECK(R.idem[3][i].state == 2 && R.idem[3][i].acked);
    memcpy(q + 6, ids[0], 16);
    CHECK(call(CTL_OP_RESULT, q, o) == CTL_ST_OK && call_id(CTL_OP_NOTIFY, ids[64], t, n) == CTL_ST_OK && call(CTL_OP_RESULT, q, o) == CTL_ST_NOT_FOUND);
    for (int i = 0; i < 64; i++) R.idem[3][i].acked = 0;
    const unsigned e0 = N.execs;
    CHECK(call_id(CTL_OP_NOTIFY, ids[65], t, n) == CTL_ST_BUSY && N.execs == e0);
    CHECK(call_id(CTL_OP_NOTIFY, ids[5], t, n) == CTL_ST_OK && N.execs == e0);        /* its answer again; when this one arrives it may go */
    CHECK(call_id(CTL_OP_NOTIFY, ids[65], t, n) == CTL_ST_OK && N.execs == e0 + 1);
    net_end();
}

static void rpc_deadlines(void) {
    uint8_t t[300], id[16], q[40];
    uint16_t code;
    size_t n = zone(t, "example.test"), o = 0;
    net_new(1000000000, 0, 500, 0);
    /* no place at the server process: BUSY at the deadline, and the same id may come again */
    R.backend = CTL_BACKEND_PLACES;
    t_fill(id, 16);
    uint64_t t0 = N.now;
    CHECK(answer_next(ask(CTL_OP_RELOAD_ZONE, id, 1000, t, n), &code, NULL) == CTL_ST_BUSY && N.now - t0 >= CTL_SEC && N.now - t0 < CTL_SEC + 10 * CTL_MSEC && N.execs == 0);
    R.backend = 0;
    CHECK(call_id(CTL_OP_RELOAD_ZONE, id, t, n) == CTL_ST_OK && N.execs == 1);
    /* it runs longer: TIMEOUT, and the outcome can be asked for */
    N.hold = true;
    t_fill(id, 16);
    CHECK(ctl_tlv_put(q, sizeof(q), &o, CTL_T_QUERY_REQUEST_ID, id, 16) == CTL_OK);
    CHECK(answer_next(ask(CTL_OP_RELOAD_ZONE, id, 1000, t, n), &code, NULL) == CTL_ST_TIMEOUT && ctl_rpc_in_progress(&R, 3) == 1);
    CHECK(call(CTL_OP_RESULT, q, o) == CTL_ST_IN_PROGRESS);
    ctl_rpc_finish(&R, N.held[0], N.now, CTL_ST_OK, NULL, 0);
    CHECK(ctl_rpc_in_progress(&R, 3) == 0 && call(CTL_OP_RESULT, q, o) == CTL_ST_OK);
    for (int i = 0; i < 64; i++) CHECK(!R.idem[3][i].state || memcmp(R.idem[3][i].id, id, 16) != 0 || !R.idem[3][i].acked);       /* TIMEOUT was acknowledged, not the outcome */
    /* the client goes away while it waits, and while it runs */
    N.nheld = 0;
    t_fill(id, 16);
    uint32_t st = ask(CTL_OP_RELOAD_ZONE, id, 5000, t, n);
    net_run(5 * CTL_MSEC);
    CHECK(N.nheld == 1);
    ctl_stream_stop(&N.a.conn, ctl_stream_find(&N.a.conn, st), CTL_ST_TIMEOUT);
    net_run(20 * CTL_MSEC);
    CHECK(ctl_rpc_in_progress(&R, 3) == 1);
    ctl_rpc_finish(&R, N.held[0], N.now, CTL_ST_OK, NULL, 0);
    memcpy(q + 6, id, 16);
    CHECK(ctl_rpc_in_progress(&R, 3) == 0 && call(CTL_OP_RESULT, q, o) == CTL_ST_OK);
    R.backend = CTL_BACKEND_PLACES;
    t_fill(id, 16);
    st = ask(CTL_OP_RELOAD_ZONE, id, 5000, t, n);
    net_run(5 * CTL_MSEC);
    CHECK(ctl_rpc_in_progress(&R, 3) == 1);
    ctl_stream_stop(&N.a.conn, ctl_stream_find(&N.a.conn, st), CTL_ST_TIMEOUT);
    net_run(20 * CTL_MSEC);
    memcpy(q + 6, id, 16);
    CHECK(ctl_rpc_in_progress(&R, 3) == 0 && call(CTL_OP_RESULT, q, o) == CTL_ST_NOT_FOUND);
    R.backend = 0;
    /* a session that ends under a running operation */
    N.nheld = 0;
    t_fill(id, 16);
    ask(CTL_OP_RELOAD_ZONE, id, 5000, t, n);
    net_run(5 * CTL_MSEC);
    CHECK(N.nheld == 1 && N.held[0]->s == &N.b);
    ctl_call_t *k = N.held[0];
    net_end();                                                           /* ctl_rpc_free() has cleared the table */
    CHECK(!k->used);
}

/* A client that cancels takes nothing with it: far more of them than there are streams, with far more octets than the window has.  The STOP comes after its request, with it, before the end of it,
 * and (with loss) before any part of it */
static void rpc_cancels(void) {
    static uint8_t small[10000], big[62000], name[61000];
    size_t ns = 0, nb = 0;
    uint8_t id[16];
    memset(name, 'x', sizeof(name));
    CHECK(ctl_tlv_put(small, sizeof(small), &ns, CTL_T_ZONE, "example.test", 12) == CTL_OK && ctl_tlv_put(small, sizeof(small), &ns, CTL_T_TEXT, name, 9000) == CTL_OK);
    CHECK(ctl_tlv_put(big, sizeof(big), &nb, CTL_T_ZONE, "example.test", 12) == CTL_OK && ctl_tlv_put(big, sizeof(big), &nb, CTL_T_TEXT, name, sizeof(name)) == CTL_OK);
    for (unsigned loss = 0; loss <= 300; loss += 300) {
        net_new(1000000000, loss, 500, loss ? 2000 : 0);
        R.backend = CTL_BACKEND_PLACES;                                  /* no request starts */
        for (int i = 0; i < 90; i++) {
            const int way = i % 3;                                       /* 0: it waits at the server; 1: both together; 2: it is longer than what is sent at once */
            uint32_t st;
            t_fill(id, 16);
            for (int k = 0; ctl_rpc_send(&N.a.conn, N.now, CTL_OP_RELOAD_ZONE, id, 60000, way == 2 ? big : small, way == 2 ? nb : ns, &st) != CTL_OK; k++) {
                CHECK(k < 20000);                                        /* (with loss a stream before it has to end first; without it there is always room) */
                CHECK(loss);
                net_step();
            }
            if (way == 0) net_run(5 * CTL_MSEC);
            CHECK(loss || way || ctl_rpc_in_progress(&R, 3) == 1);
            ctl_stream_stop(&N.a.conn, ctl_stream_find(&N.a.conn, st), CTL_ST_TIMEOUT);
            net_run(25 * CTL_MSEC);
            CHECK(loss || (ctl_rpc_in_progress(&R, 3) == 0 && N.b.conn.rx[0].consumed == N.b.conn.rx[0].sum));
        }
        if (loss) {
            N.loss = N.dup = 0;
            net_run(10 * CTL_SEC);
        }
        CHECK(ctl_rpc_in_progress(&R, 3) == 0 && N.b.conn.rx[0].consumed == N.b.conn.rx[0].sum && !N.end_a && !N.end_b);
        for (int i = 0; i < CTL_STREAMS; i++) CHECK(!N.b.conn.st[i].used && !N.a.conn.st[i].used);
        R.backend = 0;
        CHECK(call(CTL_OP_STATUS, NULL, 0) == CTL_ST_OK);
        net_end();
    }
}

/* places of the server process go to the peer that holds the fewest (12.4a) */
static void rpc_fairness(void) {
    static ctl_session_t a[5], b[5];
    static ctl_peer_budget_t bud[5];
    uint32_t st;
    uint8_t d[CTL_DGRAM_MAX];
    size_t len;
    net_new(1000000000, 0, 500, 0);
    N.hold = true;
    for (unsigned p = 0; p < 5; p++) {
        session_pair(&a[p], &b[p], 10 + p, N.now, &P, 1000);
        ctl_rpc_attach(&R, &b[p]);
        ctl_peer_budget_init(&bud[p], N.now);
    }
#define TURN(p, n) do { \
        for (int i_ = 0; i_ < (n); i_++) CHECK(ctl_rpc_send(&a[p].conn, N.now, CTL_OP_STATUS, (uint8_t[16]){ 9 }, 60000, NULL, 0, &st) == CTL_OK); \
        N.now += 20000; \
        while ((len = ctl_session_tx(C, &a[p], N.now, d)) > 0) CHECK(ctl_session_rx(C, &b[p], N.now, &b[p].remote, d, len) != CTL_RX_DROP); \
        ctl_rpc_serve(&R, &b[p], &bud[p], CTL_R_ALL, both(N.now)); \
    } while (0)
    for (unsigned p = 0; p < 5; p++) TURN(p, 8);
    ctl_rpc_tick(&R, both(N.now));
    CHECK(N.nheld == 32 && R.backend == 32);
    for (unsigned p = 0; p < 5; p++) CHECK(R.places[10 + p] == 6 || R.places[10 + p] == 7);
    /* one peer alone uses what is free, and the next one gets the next places */
    for (unsigned i = 0; i < 32; i++) ctl_rpc_finish(&R, N.held[i], N.now, CTL_ST_OK, NULL, 0);
    ctl_rpc_tick(&R, both(N.now));
    CHECK(N.nheld == 40 && R.backend == 8);
    for (unsigned i = 32; i < 40; i++) ctl_rpc_finish(&R, N.held[i], N.now, CTL_ST_OK, NULL, 0);
    CHECK(R.backend == 0);
    N.nheld = 0;
    for (unsigned p = 0; p < 5; p++) {
        ctl_session_free(&a[p]);
        ctl_session_free(&b[p]);
    }
    net_end();
}

/* ================================================= bulk transfer (13) ================================================= */

#define OBJ (3u << 20)
typedef struct {
    ctl_bulk_t b;
    bool used;
    uint8_t *data;
    size_t len;
    unsigned reads, writes;
    uint64_t bad_off;                            /* this byte is read wrong the next bad_n times, not counting the reads for the hash */
    unsigned bad_n;
    bool read_fails, write_fails;
    bool hash_read;
    unsigned skip;
    uint64_t cost;                               /* a read takes this long per KiB: the clock moves */
    unsigned again;                              /* so many of 100 calls say AGAIN */
    unsigned agains;
    unsigned dry_reads, dry_writes;              /* after so many successful calls (0: never) only AGAIN comes ... */
    uint64_t dry_for, dry_since;                 /* ... for this time */
    uint64_t pace, last;                         /* between two reads there is this time, with AGAIN */
} obj_t;
static obj_t S, D;                               /* the source and the destination */
static bool g_sender_is_a;
static ctl_bulk_desc_t g_kept;                   /* of the destination: what an interrupted transfer has left */
static uint64_t g_have;
static uint16_t g_refuse;
static uint32_t g_refuse_chunk;
static uint64_t g_total_max;

static bool obj_waits(obj_t *o, unsigned done, unsigned dry) {
    if (dry && done == dry && !o->dry_since) o->dry_since = N.now;
    const bool w = (dry && done == dry && N.now - o->dry_since < o->dry_for) || t_rand() % 100 < o->again;
    o->agains += w;
    return w;
}

static bool obj_early(obj_t *o) {
    if (o->pace && N.now - o->last < o->pace) return true;
    o->last = N.now;
    return false;
}

static int obj_read(void *arg, uint64_t off, uint8_t *p, size_t n) {
    obj_t *o = arg;
    CHECK(off + n <= o->len);
    if (obj_waits(o, o->reads, o->dry_reads) || obj_early(o)) {
        memset(p, 0xee, n);
        return CTL_ERR_AGAIN;
    }
    o->reads++;
    N.now += o->cost * n / 1024;
    if (o->read_fails) return CTL_ERR;
    memcpy(p, o->data + off, n);
    if (o->bad_n && o->bad_off >= off && o->bad_off < off + n && !(o->skip && o->skip--)) {
        o->hash_read = !o->hash_read;                                    /* the sender reads a chunk twice: for the hash, and to send it */
        if (!o->hash_read) {
            p[o->bad_off - off] ^= 1;
            o->bad_n--;
        }
    }
    return CTL_OK;
}

static int obj_write(void *arg, uint64_t off, const uint8_t *p, size_t n) {
    obj_t *o = arg;
    CHECK(off + n <= o->len);
    if (obj_waits(o, o->writes, o->dry_writes)) return CTL_ERR_AGAIN;
    o->writes++;
    if (o->write_fails) return CTL_ERR;
    memcpy(o->data + off, p, n);
    return CTL_OK;
}

static const ctl_bulk_io_t S_IO = { obj_read, NULL, &S }, D_IO = { obj_read, obj_write, &D };

/* the responder's side of a new bulk stream */
static void bulk_accept(void) {
    for (int i = 0; i < CTL_STREAMS; i++) {
        ctl_stream_t *s = &N.b.conn.st[i];
        uint8_t type;
        ctl_bulk_desc_t d;
        if (!s->used || !ctl_stream_is_bulk(s->id) || s->discard || s->reset || s->rx_reset || s->tx_fin || s->rx_base) continue;
        const int r = ctl_bulk_first(&N.b.conn, s, &type, &d);
        if (r == 0) continue;
        if (r < 0) {
            ctl_stream_reset(&N.b.conn, s, CTL_ST_BAD_REQUEST);
            ctl_stream_stop(&N.b.conn, s, CTL_ST_BAD_REQUEST);
            continue;
        }
        if (g_refuse) {
            ctl_bulk_refuse(&N.b.conn, s, N.now, type, g_refuse, g_refuse_chunk);
        } else if (type == CTL_B_PUT) {
            d.start_chunk = ctl_bulk_resume_at(&d, &g_kept, g_have);
            CHECK(!D.used && ctl_bulk_take(&D.b, C, &N.b.conn, s, N.now, &d, g_total_max, &D_IO) == CTL_OK);
            D.used = true;
        } else {
            ctl_bulk_desc_t have = { .object_type = d.object_type, .chunk_size = d.chunk_size, .total_len = S.len, .start_chunk = d.start_chunk };
            const unsigned again = S.again, dry = S.dry_reads;           /* (all of it is there when it is described) */
            const uint64_t pace = S.pace;
            S.again = S.dry_reads = 0;
            S.pace = 0;
            CHECK(ctl_bulk_describe(C, &S_IO, &have) == CTL_OK);
            S.again = again;
            S.dry_reads = dry;
            S.pace = pace;
            S.reads = 0;
            CHECK(!S.used && ctl_bulk_give(&S.b, C, &N.b.conn, s, N.now, &have, &S_IO) == CTL_OK);
            S.used = true;
        }
    }
}

static void bulk_hook(void) {
    bulk_accept();
    if (S.used) ctl_bulk_pump(&S.b, N.now);
    if (D.used) ctl_bulk_pump(&D.b, N.now);
}

static void bulk_begin(size_t len, uint64_t rate, unsigned loss) {
    net_new(rate, loss, 1000, loss ? 2000 : 0);
    memset(&S, 0, sizeof(S));
    memset(&D, 0, sizeof(D));
    memset(&g_kept, 0, sizeof(g_kept));
    g_have = 0;
    g_refuse = 0;
    g_refuse_chunk = 0;
    g_total_max = CTL_BULK_TOTAL_MAX;
    S.data = malloc(len + 1);
    D.data = calloc(1, len + 1);
    CHECK(S.data && D.data);
    t_fill(S.data, len);
    S.len = D.len = len;
    N.hook = bulk_hook;
}

static void bulk_release(void) {
    if (S.used) ctl_bulk_free(&S.b);
    if (D.used) ctl_bulk_free(&D.b);
    S.used = D.used = false;
}

static void bulk_end(void) {
    bulk_release();
    N.hook = NULL;
    free(S.data);
    free(D.data);
    net_end();
}

static ctl_bulk_desc_t bulk_start(bool put, uint32_t chunk) {
    ctl_bulk_desc_t d = { .object_type = CTL_BULK_TYPE_TEST, .chunk_size = chunk, .total_len = S.len };
    t_fill(d.object_id, sizeof(d.object_id));
    if (put) {
        CHECK(ctl_bulk_describe(C, &S_IO, &d) == CTL_OK && ctl_bulk_put(&S.b, C, &N.a.conn, N.now, &d, &S_IO) == CTL_OK);
        S.used = true;
    } else {
        CHECK(ctl_bulk_get(&D.b, C, &N.a.conn, N.now, &d, NULL, g_total_max, &D_IO) == CTL_OK);
        D.used = true;
    }
    g_sender_is_a = put;
    return d;
}

static void bulk_wait(uint64_t us) {
    for (uint64_t t = 0; t < us && !((!S.used || S.b.result) && (!D.used || D.b.result) && (S.used || D.used)); t += CTL_MSEC) net_step();
}

static void bulk_whole(void) {
    static const struct { size_t len; uint32_t chunk; } CASE[] = { { 0, 16384 }, { 1, 16384 }, { 16384, 16384 }, { 16385, 16384 }, { 200000, 65536 }, { OBJ, 1048576 } };
    for (unsigned i = 0; i < sizeof(CASE) / sizeof(CASE[0]); i++) for (int put = 0; put < 2; put++) {
        bulk_begin(CASE[i].len, 1000000000, 0);
        bulk_start(put, CASE[i].chunk);
        bulk_wait(60 * CTL_SEC);
        CHECK(S.b.result == CTL_BULK_COMPLETE && D.b.result == CTL_BULK_COMPLETE && memcmp(S.data, D.data, S.len) == 0);
        net_run(200 * CTL_MSEC);
        bulk_release();
        for (int k = 0; k < CTL_STREAMS; k++) CHECK(!N.a.conn.st[k].used && !N.b.conn.st[k].used);       /* both sides have forgotten the stream */
        CHECK(P.large == 0 && P.small == 0 && P.recv_bulk == 0);
        bulk_end();
    }
}

/* A long path (50 ms): memory and window grow until the rate limit is what holds the transfer up.  A short one (2 ms) needs no more than it has at the start. */
static uint32_t g_most_tx, g_most_rx;
static void long_hook(void) {
    bulk_hook();
    for (int i = 0; i < CTL_STREAMS; i++) for (int side = 0; side < 2; side++) {
        const ctl_stream_t *const s = side ? &N.b.conn.st[i] : &N.a.conn.st[i];
        if (s->used && s->tx_cap > g_most_tx) g_most_tx = s->tx_cap;
        if (s->used && s->rx_extra > g_most_rx) g_most_rx = s->rx_extra;
    }
}
static void bulk_long_path(void) {
    for (int slow = 0; slow < 2; slow++) for (int put = 0; put < 2; put++) {
        bulk_begin(24u << 20, 90000000, 0);
        N.delay = slow ? 25000 : 1000;
        for (int side = 0; side < 2; side++) {                          /* (as after a handshake over this path) */
            ctl_cc_t *const c = side ? &N.b.conn.cc : &N.a.conn.cc;
            c->srtt = c->min_rtt = c->latest = 2 * N.delay + 1000;
        }
        N.hook = long_hook;
        g_most_tx = g_most_rx = 0;
        bulk_start(put, 65536);
        const uint64_t t0 = N.now;
        bulk_wait(60 * CTL_SEC);
        const double mbit = (double)S.len * 8 / (double)(N.now - t0);
        printf("  round trip %d ms, %s: %.0f Mbit/s, memory %u, window %u\n", slow ? 50 : 2, put ? "put" : "get", mbit, g_most_tx, g_most_rx);
        CHECK(S.b.result == CTL_BULK_COMPLETE && D.b.result == CTL_BULK_COMPLETE && memcmp(S.data, D.data, S.len) == 0);
        CHECK(slow ? g_most_tx == CTL_BULK_SEND_MAX && g_most_rx == CTL_BULK_WINDOW_MAX && mbit > 60 : g_most_rx == CTL_BULK_WINDOW_MIN && g_most_tx <= 2 * CTL_BULK_SEND_MEM && mbit > 80);
        bulk_end();
    }
}

static void bulk_loss(void) {
    for (unsigned loss = 20; loss <= 100; loss += 40) for (int put = 0; put < 2; put++) {
        uint8_t t[300];
        const size_t n = zone(t, "example.test");
        bulk_begin(1 << 20, 100000000, loss);
        bulk_start(put, 65536);
        unsigned ok = 0;
        for (int i = 0; i < 10; i++) ok += call(CTL_OP_NOTIFY, t, n) == CTL_ST_OK;                       /* RPC goes on beside it */
        CHECK(ok == 10 && N.execs == 10);
        bulk_wait(300 * CTL_SEC);
        CHECK(S.b.result == CTL_BULK_COMPLETE && D.b.result == CTL_BULK_COMPLETE && memcmp(S.data, D.data, S.len) == 0 && !N.end_a && !N.end_b);
        bulk_end();
    }
}

static void bulk_resume(void) {
    for (int put = 0; put < 2; put++) {
        bulk_begin(40 * 16384 + 5, 20000000, 0);
        ctl_bulk_desc_t d = bulk_start(put, 16384);
        while (!S.used || S.b.next < 3) net_step();
        CHECK(!S.b.result);
        S.b.stop = true;                                                 /* before a rekey (13.4) */
        bulk_wait(10 * CTL_SEC);
        CHECK(S.b.result == CTL_BULK_PARTIAL && D.b.result == CTL_BULK_PARTIAL && S.b.resume == D.b.resume && D.b.resume > 0 && D.b.resume < 41);
        const uint64_t have = D.b.resume;
        const ctl_bulk_desc_t kept = D.b.d;
        bulk_release();
        const unsigned w = D.writes;
        if (put) {
            g_kept = kept;
            memcpy(g_kept.object_id, d.object_id, 48);
            g_have = have;
            CHECK(ctl_bulk_put(&S.b, C, &N.a.conn, N.now, &d, &S_IO) == CTL_OK);
            S.used = true;
        } else {
            d.start_chunk = have;
            CHECK(ctl_bulk_get(&D.b, C, &N.a.conn, N.now, &d, &kept, g_total_max, &D_IO) == CTL_OK);
            D.used = true;
        }
        bulk_wait(60 * CTL_SEC);
        CHECK(S.b.result == CTL_BULK_COMPLETE && D.b.result == CTL_BULK_COMPLETE && memcmp(S.data, D.data, S.len) == 0 && D.writes - w == 41 - have);
        bulk_release();
        /* the object has changed: the receiver has to begin at 0 again */
        S.data[5] ^= 1;
        if (put) {
            CHECK(ctl_bulk_describe(C, &S_IO, &d) == CTL_OK && ctl_bulk_resume_at(&d, &g_kept, have) == 0);
            CHECK(ctl_bulk_put(&S.b, C, &N.a.conn, N.now, &d, &S_IO) == CTL_OK);
            S.used = true;
            bulk_wait(60 * CTL_SEC);
            CHECK(S.b.result == CTL_BULK_COMPLETE && memcmp(S.data, D.data, S.len) == 0);
        } else {
            CHECK(ctl_bulk_get(&D.b, C, &N.a.conn, N.now, &d, &kept, g_total_max, &D_IO) == CTL_OK);
            D.used = true;
            bulk_wait(60 * CTL_SEC);
            CHECK(D.b.result == CTL_BULK_ABORTED && D.b.status == CTL_ST_PRECONDITION && S.b.result == CTL_BULK_ABORTED);
        }
        bulk_end();
    }
    ctl_bulk_desc_t a = { .chunk_size = 16384, .total_len = 100000 }, b = a;
    CHECK(ctl_bulk_resume_at(&a, &b, 7) == 7 && ctl_bulk_resume_at(&a, &b, 8) == 0);
    b.object_id[1] = 1;
    CHECK(ctl_bulk_resume_at(&a, &b, 7) == 0);
}

/* A receiver that hands on what comes and cannot read it back: it is broken off again and again, at every kind of place, and goes on with the hashes that it has kept */
static int stream_write(void *arg, uint64_t off, const uint8_t *p, size_t n) {
    obj_t *const o = arg;
    if (off != o->last) return CTL_ERR;          /* only in their order */
    const int r = obj_write(arg, off, p, n);
    if (r == CTL_OK) o->last += n;
    return r;
}
static const ctl_bulk_io_t STREAM_IO = { NULL, stream_write, &D };

static void get_on(ctl_bulk_desc_t *d, ctl_bulk_kept_t *k) {
    const uint64_t have = k->have;
    CHECK(ctl_bulk_get_on(&D.b, C, &N.a.conn, N.now, d, k, g_total_max, &STREAM_IO) == CTL_OK && !k->have && !k->h_object && !k->h_root && D.b.hashed == have);
    D.used = true;
}

/* it is let go of, as when its session ends or nobody wants it for now */
static void get_off(ctl_bulk_kept_t *k) {
    ctl_bulk_keep(&D.b, k);
    CHECK(!D.b.h_object && !D.b.h_root);
    ctl_stream_t *const s = ctl_stream_find(&N.a.conn, D.b.stream);
    ctl_bulk_free(&D.b);
    D.used = false;
    if (s) {
        ctl_stream_reset(&N.a.conn, s, CTL_ST_BUSY);
        ctl_stream_stop(&N.a.conn, s, CTL_ST_BUSY);
    }
    net_run(200 * CTL_MSEC);
    bulk_release();
}

static void bulk_go_on(void) {
    enum { CHUNK = 16384, CHUNKS = 41 };
    ctl_bulk_kept_t k = { .have = 0 }, none = { .have = 0 };
    bulk_begin(40 * CHUNK + 5, 20000000, 0);
    ctl_bulk_desc_t d = { .object_type = CTL_BULK_TYPE_TEST, .chunk_size = CHUNK };
    unsigned stops = 0;
    for (get_on(&d, &k); D.b.result != CTL_BULK_COMPLETE; get_on(&d, &k)) {
        const uint64_t from = D.b.hashed;
        while (!D.b.result && !(D.b.hashed == from + 3 && D.b.buf_got > 1000)) net_step();      /* (in the middle of a chunk) */
        if (D.b.result) break;
        if (stops++ % 2) {                       /* the other side stops, or this one lets go of it, as when its session ends */
            S.b.stop = true;
            bulk_wait(10 * CTL_SEC);
            if (D.b.result == CTL_BULK_COMPLETE) break;                  /* (the last chunk was on its way) */
            CHECK(D.b.result == CTL_BULK_PARTIAL);
        }
        const uint64_t next = D.b.next;
        get_off(&k);
        CHECK(k.have == next && k.have >= from + 3);
    }
    CHECK(stops > 5 && D.b.result == CTL_BULK_COMPLETE && D.writes == CHUNKS && memcmp(S.data, D.data, S.len) == 0);
    ctl_bulk_keep(&D.b, &k);                     /* whole: there is nothing left to go on with */
    CHECK(!k.have && !k.h_object);
    bulk_wait(CTL_SEC);
    bulk_release();
    /* everything has come, and only the end is missing (the last chunks are taken by hand, because the end is in the same packet) */
    uint8_t h[CTL_HASH_LEN];
    D.last = 0;
    get_on(&d, &k);
    while (D.b.hashed < CHUNKS / 2) net_step();
    get_off(&k);
    CHECK(k.have >= CHUNKS / 2 && k.have < CHUNKS);
    for (; k.have < CHUNKS; k.have++) {
        const uint8_t *const p = S.data + k.have * CHUNK;
        const size_t n = k.have == CHUNKS - 1 ? 5 : CHUNK;
        CHECK(ctl_bulk_chunk_hash(C, k.have, p, n, h) == CTL_OK && ctl_hasher_add(k.h_object, p, n) == CTL_OK && ctl_hasher_add(k.h_root, h, sizeof(h)) == CTL_OK);
    }
    const unsigned w = D.writes;
    get_on(&d, &k);
    bulk_wait(60 * CTL_SEC);
    CHECK(D.b.result == CTL_BULK_COMPLETE && S.b.result == CTL_BULK_COMPLETE && D.writes == w);
    bulk_release();
    /* another object meanwhile: what is kept is of no use, and the transfer says so */
    D.last = 0;
    get_on(&d, &k);
    while (D.b.hashed < 4) net_step();
    get_off(&k);
    S.data[S.len - 1] ^= 1;
    get_on(&d, &k);
    bulk_wait(60 * CTL_SEC);
    CHECK(D.b.result == CTL_BULK_ABORTED && D.b.status == CTL_ST_PRECONDITION && D.writes < 3 * CHUNKS);
    bulk_release();
    net_run(200 * CTL_MSEC);
    /* what was handed on was changed on the way to the hashes that are kept: the object is not whole */
    D.last = 0;
    get_on(&d, &k);
    while (D.b.hashed < 4) net_step();
    get_off(&k);
    CHECK(ctl_hasher_add(k.h_object, "x", 1) == CTL_OK);
    get_on(&d, &k);
    bulk_wait(60 * CTL_SEC);
    CHECK(D.b.result == CTL_BULK_ABORTED && D.b.status == CTL_ST_FAILED && D.b.resume == 0);
    ctl_bulk_keep(&D.b, &k);
    CHECK(!k.have);
    bulk_release();
    net_run(200 * CTL_MSEC);
    /* no stream is free: what is kept stays */
    D.last = 0;
    get_on(&d, &k);
    while (D.b.hashed < 2) net_step();
    get_off(&k);
    N.a.conn.theirs.max_bulk_streams = 0;
    CHECK(ctl_bulk_get_on(&D.b, C, &N.a.conn, N.now, &d, &k, g_total_max, &STREAM_IO) == CTL_ERR_BUSY && k.have == 2 && k.h_object && k.h_root);
    CHECK(ctl_bulk_get_on(&D.b, C, &N.a.conn, N.now, &d, &none, g_total_max, &STREAM_IO) == CTL_ERR_BUSY);
    ctl_bulk_kept_free(&k);
    ctl_bulk_kept_free(&k);
    CHECK(!k.have && !k.h_object);
    bulk_end();
}

/* One chunk is missing at the end of a large object.  The process that has the kept chunks sleeps until a deadline of ctl_conn_deadline() or a packet, as
 * the daemon will; a loop that comes round every millisecond would hide that nobody asks for the next call. */
static void bulk_resume_by_timer(void) {
    enum { CHUNK = 16384, KEPT = 1200 };
    for (int slow = 0; slow < 3; slow++) for (int put = 0; put < 2; put++) {                            /* 2: slow, and packets are lost */
        bulk_begin((size_t)KEPT * CHUNK + 5, 1000000000, slow == 2 ? 100 : 0);
        memcpy(D.data, S.data, (size_t)KEPT * CHUNK);
        ctl_bulk_desc_t d = { .object_type = CTL_BULK_TYPE_TEST, .chunk_size = CHUNK, .total_len = S.len };
        CHECK(ctl_bulk_describe(C, &S_IO, &d) == CTL_OK);
        if (slow) D.cost = 75 * CTL_SEC / (KEPT * (CHUNK / 1024));
        if (put) {
            g_kept = d;
            g_have = KEPT;
            CHECK(ctl_bulk_put(&S.b, C, &N.a.conn, N.now, &d, &S_IO) == CTL_OK);
            S.used = true;
        } else {
            const ctl_bulk_desc_t kept = d;
            d.start_chunk = KEPT;
            CHECK(ctl_bulk_get(&D.b, C, &N.a.conn, N.now, &d, &kept, g_total_max, &D_IO) == CTL_OK);
            D.used = true;
        }
        const uint64_t t0 = N.now;
        while (N.now < t0 + 300 * CTL_SEC && !(S.used && S.b.result && D.used && D.b.result)) {
            net_step();
            N.now -= CTL_MSEC;                                           /* it is this loop that says when the next call comes */
            const uint64_t a = ctl_conn_deadline(&N.a.conn, N.now), b = ctl_conn_deadline(&N.b.conn, N.now);
            uint64_t t = a < b ? a : b;
            for (unsigned i = 0; i < N.nq; i++) if (N.q[i].at < t) t = N.q[i].at;
            N.now = t > N.now ? t : N.now + 1;
        }
        const uint64_t took = N.now - t0;
        CHECK(S.b.result == CTL_BULK_COMPLETE && D.b.result == CTL_BULK_COMPLETE && memcmp(S.data, D.data, S.len) == 0 && D.writes == 1);
        CHECK(slow ? took > 2 * CTL_STREAM_STALL && took < 90 * CTL_SEC : took < 5 * CTL_SEC);
        bulk_end();
    }
}

/* The object says AGAIN now and then, at every place where it is asked: nothing is lost and nothing is hashed, sent or stored twice, also when chunks are repeated */
static void bulk_again(void) {
    enum { CHUNK = 16384, KEPT = 7 };
    for (int k = 0; k < 24; k++) {
        const bool put = k & 1, kept = k & 2;
        bulk_begin(20 * CHUNK + 5, 1000000000, k >= 16 ? 60 : 0);
        ctl_bulk_desc_t d = { .object_type = CTL_BULK_TYPE_TEST, .chunk_size = CHUNK, .total_len = S.len };
        CHECK(ctl_bulk_describe(C, &S_IO, &d) == CTL_OK);
        S.reads = 0;
        if (kept) {
            memcpy(D.data, S.data, KEPT * CHUNK);
            g_kept = d;
            g_have = KEPT;
        }
        if (put) {
            CHECK(ctl_bulk_put(&S.b, C, &N.a.conn, N.now, &d, &S_IO) == CTL_OK);
            S.used = true;
        } else {
            const ctl_bulk_desc_t have = d;
            d.start_chunk = kept ? KEPT : 0;
            CHECK(ctl_bulk_get(&D.b, C, &N.a.conn, N.now, &d, kept ? &have : NULL, g_total_max, &D_IO) == CTL_OK);
            D.used = true;
        }
        S.again = 10 + 3 * (unsigned)k;
        D.again = 80 - 3 * (unsigned)k;
        if (k & 4) {                                                     /* three octets are sent wrong */
            S.bad_off = 10 * CHUNK + 77;
            S.bad_n = 2;
            S.skip = !put;
        }
        bulk_wait(100 * CTL_SEC);
        CHECK(S.b.result == CTL_BULK_COMPLETE && D.b.result == CTL_BULK_COMPLETE && memcmp(S.data, D.data, S.len) == 0);
        CHECK(S.agains > 10 && D.agains > 0 && D.writes == (kept ? 21 - KEPT : 21) && !S.b.part.h && !D.b.part.h && !D.b.held && S.b.idle_since == 0 && D.b.idle_since == 0);
        unsigned tries = 0;                                              /* a chunk is repeated when it came wrong, and only then */
        for (unsigned i = 0; i < S.b.nagain; i++) tries += S.b.again[i].tries;
        CHECK(tries == (k & 4 ? 2 : 0));
        bulk_end();
    }
    /* a description needs all of the object */
    bulk_begin(5 * CHUNK, 1000000000, 0);
    ctl_bulk_desc_t d = { .object_type = CTL_BULK_TYPE_TEST, .chunk_size = CHUNK, .total_len = S.len };
    S.dry_reads = 6;
    S.dry_for = CTL_SEC;
    CHECK(ctl_bulk_describe(C, &S_IO, &d) == CTL_ERR);
    bulk_end();
}

/* The object gives nothing for a while, or not at all.  1 chunk = 4 reads for its hash and 4 to send it */
static void bulk_dry(void) {
    enum { CHUNK = 16384 };
    enum { S_BOUNDARY = 0, S_IN_HASH, S_IN_CHUNK, S_REPEAT, D_WRITE, D_LAST_WRITE, D_BACK, CASES };
    for (int k = 0; k < CASES; k++) for (int put = 0; put < 2; put++) for (int ever = 0; ever < 2; ever++) {
        bulk_begin(6 * CHUNK, 1000000000, 0);
        ctl_bulk_desc_t d = { .object_type = CTL_BULK_TYPE_TEST, .chunk_size = CHUNK, .total_len = S.len };
        CHECK(ctl_bulk_describe(C, &S_IO, &d) == CTL_OK);
        S.reads = 0;
        S.dry_for = D.dry_for = ever ? 1000 * CTL_SEC : 15 * CTL_SEC;
        if (k == S_BOUNDARY) S.dry_reads = 3 * 8;
        if (k == S_IN_HASH) S.dry_reads = 3 * 8 + 2;
        if (k == S_IN_CHUNK) S.dry_reads = 3 * 8 + 6;
        if (k == S_REPEAT) {                                             /* the last octet goes out wrong: it is repeated after COMPLETE */
            S.bad_off = 6 * CHUNK - 1;
            S.bad_n = 1;
            S.skip = !put;
            S.dry_reads = 6 * 8 + 1;
        }
        if (k == D_WRITE) D.dry_writes = 3;
        if (k == D_LAST_WRITE) D.dry_writes = 5;                         /* (END has come already) */
        if (k == D_BACK) {
            memcpy(D.data, S.data, 4 * CHUNK);
            g_kept = d;
            g_have = 4;
            D.dry_reads = 9;
        }
        const uint64_t t0 = N.now;
        if (put) {
            CHECK(ctl_bulk_put(&S.b, C, &N.a.conn, N.now, &d, &S_IO) == CTL_OK);
            S.used = true;
        } else {
            const ctl_bulk_desc_t have = d;
            d.start_chunk = g_have;
            CHECK(ctl_bulk_get(&D.b, C, &N.a.conn, N.now, &d, g_have ? &have : NULL, g_total_max, &D_IO) == CTL_OK);
            D.used = true;
        }
        if (k == D_BACK) {                                               /* it waits, and does not ask to be called at once */
            for (int i = 0; i < 2000; i++) net_step();
            CHECK(D.b.idle_since && ctl_conn_deadline(D.b.conn, N.now) > N.now);
        }
        bulk_wait(100 * CTL_SEC);
        const uint64_t took = N.now - t0;
        if (!ever) {
            CHECK(S.b.result == CTL_BULK_COMPLETE && D.b.result == CTL_BULK_COMPLETE && memcmp(S.data, D.data, S.len) == 0 && took > 14 * CTL_SEC && took < 17 * CTL_SEC);
        } else {
            CHECK(took > 19 * CTL_SEC && took < 22 * CTL_SEC);           /* told by the side whose object it is, before the other one gives up */
            if (k == S_BOUNDARY || k == S_IN_HASH) CHECK(S.b.result == CTL_BULK_PARTIAL && D.b.result == CTL_BULK_PARTIAL && S.b.resume == 3 && D.b.resume == 3);
            else CHECK(S.b.result == CTL_BULK_ABORTED && D.b.result == CTL_BULK_ABORTED && S.b.status == CTL_ST_BUSY && D.b.status == CTL_ST_BUSY);
            static const uint64_t RESUME[CASES] = { 3, 3, 3, 5, 3, 5, 6 };
            CHECK(D.b.resume == RESUME[k]);
        }
        net_run(200 * CTL_MSEC);
        bulk_release();
        for (int i = 0; i < CTL_STREAMS; i++) CHECK(!N.a.conn.st[i].used && !N.b.conn.st[i].used);
        CHECK(P.large == 0 && P.small == 0 && P.recv_bulk == 0);
        bulk_end();
    }
}

/* The object is slow, and steady: 4 KiB in 5.5 s, so that the hash of one chunk alone takes 22 s.  It has not said AGAIN for 20 s without a byte, and nobody ends the transfer; at the
 * sender, and at a receiver that reads back what it has kept */
static void bulk_slow_object(void) {
    enum { CHUNK = 16384 };
    for (int back = 0; back < 2; back++) for (int put = 0; put < 2; put++) {
        bulk_begin(4 * CHUNK, 1000000000, 0);
        ctl_bulk_desc_t d = { .object_type = CTL_BULK_TYPE_TEST, .chunk_size = CHUNK, .total_len = S.len };
        CHECK(ctl_bulk_describe(C, &S_IO, &d) == CTL_OK);
        if (back) {
            memcpy(D.data, S.data, 3 * CHUNK);
            g_kept = d;
            g_have = 3;
        }
        *(back ? &D.pace : &S.pace) = 5500 * CTL_MSEC;
        const uint64_t t0 = N.now;
        if (put) {
            CHECK(ctl_bulk_put(&S.b, C, &N.a.conn, N.now, &d, &S_IO) == CTL_OK);
            S.used = true;
        } else {
            const ctl_bulk_desc_t have = d;
            d.start_chunk = g_have;
            CHECK(ctl_bulk_get(&D.b, C, &N.a.conn, N.now, &d, back ? &have : NULL, g_total_max, &D_IO) == CTL_OK);
            D.used = true;
        }
        bulk_wait(300 * CTL_SEC);
        CHECK(S.b.result == CTL_BULK_COMPLETE && D.b.result == CTL_BULK_COMPLETE && memcmp(S.data, D.data, S.len) == 0 && N.now - t0 > (back ? 60 : 160) * CTL_SEC);
        bulk_end();
    }
}

/* A transfer that is given up while it still has kept chunks to hash: its stream does not go on asking to be called at once */
static void bulk_free_at_work(void) {
    enum { CHUNK = 16384, KEPT = 200 };
    bulk_begin((KEPT + 1) * CHUNK, 1000000000, 0);
    ctl_bulk_desc_t d = { .object_type = CTL_BULK_TYPE_TEST, .chunk_size = CHUNK, .total_len = S.len };
    CHECK(ctl_bulk_describe(C, &S_IO, &d) == CTL_OK);
    memcpy(D.data, S.data, KEPT * CHUNK);
    const ctl_bulk_desc_t have = d;
    d.start_chunk = KEPT;
    CHECK(ctl_bulk_get(&D.b, C, &N.a.conn, N.now, &d, &have, g_total_max, &D_IO) == CTL_OK);
    D.used = true;
    const ctl_stream_t *const s = ctl_stream_find(D.b.conn, D.b.stream);
    for (int i = 0; i < 10000 && !s->work; i++) net_step();
    CHECK(s->used && s->work && D.b.result == CTL_BULK_RUNNING && ctl_conn_deadline(&N.a.conn, N.now) == N.now);
    ctl_bulk_free(&D.b);
    D.used = false;
    net_run(200 * CTL_MSEC);
    CHECK(s->used && !s->work && ctl_conn_deadline(&N.a.conn, N.now) > N.now);
    bulk_end();
}

/* The sender stops while the receiver cannot store a chunk: its last word is read when the chunk is stored */
static void bulk_dry_stop(void) {
    for (int put = 0; put < 2; put++) {
        bulk_begin(40 * 16384, 2000000, 0);                              /* (slow: the end of the stream has come too when the chunk is still held) */
        D.dry_writes = 3;
        D.dry_for = 5 * CTL_SEC;
        bulk_start(put, 16384);
        while (!(D.used && D.b.next > 0)) net_step();
        S.b.stop = true;
        while (!D.b.held) net_step();
        for (int i = 0; i < 3000; i++) net_step();
        CHECK(D.b.held && D.b.result == CTL_BULK_RUNNING && S.b.result == CTL_BULK_PARTIAL && ctl_stream_ended(ctl_stream_find(D.b.conn, D.b.stream)));
        bulk_wait(60 * CTL_SEC);
        CHECK(D.b.result == CTL_BULK_PARTIAL && D.b.resume == S.b.resume && D.b.resume > 3 && D.b.resume < 40 && memcmp(S.data, D.data, D.b.resume * 16384) == 0);
        bulk_end();
    }
}

static void bulk_errors(void) {
    /* a chunk that arrives wrong once, three times, always */
    for (unsigned bad = 1; bad <= 5; bad++) for (int put = 0; put < 2; put++) {
        if (bad == 2) continue;
        bulk_begin(200000, 1000000000, 0);
        if (put) bulk_start(put, 16384);
        S.bad_off = 50000;
        S.bad_n = bad;
        S.hash_read = false;
        S.skip = !put;                                                   /* the responder describes the object first, which reads it once */
        if (!put) bulk_start(put, 16384);
        bulk_wait(60 * CTL_SEC);
        if (bad <= 3) CHECK(S.b.result == CTL_BULK_COMPLETE && D.b.result == CTL_BULK_COMPLETE && memcmp(S.data, D.data, S.len) == 0 && S.bad_n == 0);
        else CHECK(S.b.result == CTL_BULK_ABORTED && D.b.result == CTL_BULK_ABORTED && D.b.status == CTL_ST_FAILED && S.b.status == CTL_ST_FAILED && D.b.resume == 3);
        bulk_end();
    }
    for (int k = 0; k < 5; k++) for (int put = 0; put < 2; put++) {
        bulk_begin(200000, 1000000000, 0);
        if (k == 0) D.write_fails = true;
        if (k == 1 || k == 2) {                                          /* the description is wrong: the object, or the root */
            ctl_bulk_desc_t d = { .object_type = CTL_BULK_TYPE_TEST, .chunk_size = 16384, .total_len = S.len };
            if (!put) {
                bulk_end();
                continue;
            }
            CHECK(ctl_bulk_describe(C, &S_IO, &d) == CTL_OK);
            (k == 1 ? d.object_hash : d.chunk_root)[7] ^= 1;
            CHECK(ctl_bulk_put(&S.b, C, &N.a.conn, N.now, &d, &S_IO) == CTL_OK);
            S.used = true;
        } else {
            bulk_start(put, 16384);
        }
        if (k == 3) {
            while (!(S.used && S.b.started)) net_step();
            S.read_fails = true;                                         /* at the sender */
        }
        if (k == 4) {
            while (!(D.used && D.b.next > 0)) net_step();
            D.read_fails = false;
            ctl_stream_t *s = ctl_stream_find(D.b.conn, D.b.stream);
            ctl_stream_reset(D.b.conn, s, CTL_ST_DENIED);
        }
        bulk_wait(60 * CTL_SEC);
        CHECK(S.b.result == CTL_BULK_ABORTED && D.b.result == CTL_BULK_ABORTED);
        if (k == 1 || k == 2) CHECK(D.b.resume == 0 && D.b.status == CTL_ST_FAILED && S.b.status == CTL_ST_FAILED);
        net_run(200 * CTL_MSEC);
        for (int i = 0; i < CTL_STREAMS; i++) CHECK(!N.a.conn.st[i].used && !N.b.conn.st[i].used);
        bulk_end();
    }
}

static void bulk_refusals(void) {
    /* chunk_size only with TOO_LARGE */
    static const struct { uint16_t st; uint32_t chunk, want; } CASE[] = { { CTL_ST_TOO_LARGE, 32768, 32768 }, { CTL_ST_TOO_LARGE, 0, 0 }, { CTL_ST_DENIED, 32768, 0 }, { CTL_ST_NOT_FOUND, 0, 0 } };
    for (unsigned i = 0; i < 4; i++) for (int put = 0; put < 2; put++) {
        bulk_begin(200000, 1000000000, 0);
        g_refuse = CASE[i].st;
        g_refuse_chunk = CASE[i].chunk;
        bulk_start(put, 65536);
        bulk_wait(10 * CTL_SEC);
        const ctl_bulk_t *b = put ? &S.b : &D.b;
        CHECK(b->result == CTL_BULK_ABORTED && b->status == CASE[i].st && (!put || b->accept_chunk == CASE[i].want) && D.writes == 0);
        bulk_end();
    }
    /* limits of the receiver of a GET */
    bulk_begin(200000, 1000000000, 0);
    g_total_max = 199999;
    bulk_start(false, 65536);
    bulk_wait(10 * CTL_SEC);
    CHECK(D.b.result == CTL_BULK_ABORTED && D.b.status == CTL_ST_TOO_LARGE && D.writes == 0);
    bulk_release();
    /* what cannot start */
    ctl_bulk_desc_t d = { .object_type = CTL_BULK_TYPE_TEST, .chunk_size = 16385, .total_len = S.len };
    CHECK(ctl_bulk_describe(C, &S_IO, &d) == CTL_ERR && ctl_bulk_put(&S.b, C, &N.a.conn, N.now, &d, &S_IO) == CTL_ERR && ctl_bulk_get(&D.b, C, &N.a.conn, N.now, &d, NULL, 1, &D_IO) == CTL_ERR);
    d.chunk_size = 16384;
    ctl_stream_t *x = ctl_stream_open(&N.a.conn, N.now, true), *y = ctl_stream_open(&N.a.conn, N.now, true);
    CHECK((x && y) || !y);
    while (ctl_stream_open(&N.a.conn, N.now, true)) {}
    CHECK(ctl_bulk_put(&S.b, C, &N.a.conn, N.now, &d, &S_IO) == CTL_ERR_BUSY && ctl_bulk_get(&D.b, C, &N.a.conn, N.now, &d, NULL, 1, &D_IO) == CTL_ERR_BUSY);
    bulk_end();
    /* the responder has no memory left: nothing is kept */
    conn_new(false, true);
    uint8_t m[200];
    d.start_chunk = 0;
    size_t n = ctl_bulk_put_desc(m, CTL_B_PUT, &(ctl_bulk_desc_t){ .object_type = 1, .hash_alg = 1, .chunk_size = 1 << 20, .total_len = 5 });
    CHECK(in_data(2, 0, m, n, false) == CTL_OK);
    ctl_stream_t *s = ctl_stream_find(&K, 2);
    uint8_t type;
    CHECK(ctl_bulk_first(&K, s, &type, &d) == 1 && type == CTL_B_PUT && d.chunk_size == 1 << 20);
    CHECK(ctl_bulk_take(&D.b, C, &K, s, g_now, &d, 4, &D_IO) == CTL_ERR);
    P.recv_peer[3] = 1024 * 1024;
    CHECK(ctl_bulk_take(&D.b, C, &K, s, g_now, &d, 5, &D_IO) == CTL_ERR_BUSY && P.recv_bulk == 0);
    P.recv_peer[3] = CTL_POOL_RECV_PEER - (1 << 20) - 64;
    CHECK(ctl_bulk_take(&D.b, C, &K, s, g_now, &d, 5, &D_IO) == CTL_ERR_BUSY && P.recv_bulk == 0 && P.small == 0);
    P.recv_peer[3] = 0;
    P.small = CTL_POOL_SMALLS;
    CHECK(ctl_bulk_take(&D.b, C, &K, s, g_now, &d, 5, &D_IO) == CTL_ERR_BUSY);
    ctl_bulk_refuse(&K, s, g_now, CTL_B_PUT, CTL_ST_BUSY, 0);            /* no memory for the refusal either */
    CHECK(s->reset && s->reset_code == CTL_ST_BUSY);
    P.small = 0;
    conn_end();
    /* the same for a transfer that this side starts: the stream is given back, and the other side hears of it at most by its number */
    conn_new(true, true);
    d = (ctl_bulk_desc_t){ .object_type = 1, .hash_alg = 1, .chunk_size = 1 << 20, .total_len = 5 };
    P.large_peer[3] = CTL_POOL_LARGE_PEER;
    CHECK(ctl_bulk_put(&S.b, C, &K, g_now, &d, &S_IO) == CTL_ERR_BUSY);
    P.large_peer[3] = 0;
    P.recv_peer[3] = 1024 * 1024;
    CHECK(ctl_bulk_get(&D.b, C, &K, g_now, &d, NULL, 5, &D_IO) == CTL_ERR_BUSY && P.recv_bulk == 0 && P.small == 0 && P.large == 0);
    P.recv_peer[3] = 0;
    conn_end();
    /* first messages that are none */
    for (int k = 0; k < 5; k++) {
        conn_new(false, true);
        ctl_bulk_desc_t e = { .object_type = 1, .hash_alg = 1, .chunk_size = k == 0 ? 1000 : 16384, .total_len = k == 1 ? (1ULL << 40) + 1 : 5 };
        n = ctl_bulk_put_desc(m, k == 2 ? CTL_B_HEADER : CTL_B_PUT, &e);
        if (k == 3) m[8 + 2] = 2;                                        /* hash_alg */
        CHECK(in_data(2, 0, m, k == 4 ? 20 : n, k == 4) == CTL_OK && ctl_bulk_first(&K, ctl_stream_find(&K, 2), &type, &d) == CTL_ERR);
        conn_end();
    }
}

/* a sender against a receiver made by hand: the limits of repeats (13.3) */
static ctl_bulk_t g_b;
static uint64_t g_in_off;
static ctl_stream_t *hand_sender(size_t len, uint32_t chunk) {
    uint8_t m[200], type;
    ctl_bulk_desc_t d;
    memset(&S, 0, sizeof(S));
    S.data = calloc(1, len);
    S.len = len;
    CHECK(S.data);
    conn_new(false, true);
    const size_t n = ctl_bulk_put_desc(m, CTL_B_GET, &(ctl_bulk_desc_t){ .object_type = 7, .chunk_size = chunk });
    CHECK(in_data(2, 0, m, n, false) == CTL_OK);
    g_in_off = n;
    ctl_stream_t *s = ctl_stream_find(&K, 2);
    CHECK(ctl_bulk_first(&K, s, &type, &d) == 1 && type == CTL_B_GET && d.object_type == 7);
    d.total_len = len;
    CHECK(ctl_bulk_describe(C, &S_IO, &d) == CTL_OK && ctl_bulk_give(&g_b, C, &K, s, g_now, &d, &S_IO) == CTL_OK);
    s->tx_limit = K.tx[1].limit = 1ULL << 40;
    return s;
}
static void hand_run(void) {
    for (int i = 0; i < 3000; i++) {
        ctl_bulk_pump(&g_b, g_now);
        out(true);
        g_now += 1000;
        ctl_conn_tick(&K, g_now);
        if (!O.data && i > 20) return;
    }
}
static void hand_msg(const uint8_t *m, size_t n) {
    CHECK(in_data(2, g_in_off, m, n, false) == CTL_OK);
    g_in_off += n;
    ctl_bulk_pump(&g_b, g_now);
}
static void hand_nack(uint64_t first, unsigned n) {
    uint64_t idx[CTL_BULK_NACK_MAX];
    uint8_t m[CTL_BULK_CTRL_MAX];
    for (unsigned i = 0; i < n; i++) idx[i] = first + i;
    const size_t len = ctl_bulk_put_nack(m, idx, n);
    if (len > 1100) {
        CHECK(in_data(2, g_in_off, m, 1100, false) == CTL_OK);
        g_in_off += 1100;
        hand_msg(m + 1100, len - 1100);
    } else {
        hand_msg(m, len);
    }
}
static void hand_end(void) {
    ctl_bulk_free(&g_b);
    conn_end();
    free(S.data);
}

static void bulk_repeat_limits(void) {
    uint8_t m[100];
    hand_sender(100000, 16384);                                          /* 7 chunks */
    hand_run();
    CHECK(g_b.complete && !g_b.result && g_b.next == 7);
    for (int i = 0; i < 3; i++) {
        hand_nack(2, 1);
        CHECK(!g_b.result);
        hand_run();
        CHECK(!g_b.result && g_b.waiting == 0);
    }
    hand_nack(2, 1);                                                     /* the fourth time */
    CHECK(g_b.result == CTL_BULK_ABORTED && g_b.status == CTL_ST_FAILED);
    out(true);
    CHECK(O.f[CTL_F_STREAM].u.stream.fin);
    hand_end();
    hand_sender(100000, 16384);
    hand_run();
    hand_nack(7, 1);                                                     /* never sent, although COMPLETE was said */
    CHECK(g_b.result == CTL_BULK_ABORTED);
    hand_end();
    hand_sender(100000, 16384);
    hand_run();
    const uint64_t twice[2] = { 3, 3 };
    hand_msg(m, ctl_bulk_put_nack(m, twice, 2));
    CHECK(g_b.result == CTL_BULK_ABORTED);
    hand_end();
    /* 4 MiB are 256 chunks of 16 KiB */
    hand_sender(300 * 16384, 16384);
    hand_run();
    CHECK(g_b.next == 300);
    hand_nack(0, 256);
    CHECK(!g_b.result && g_b.waiting > CTL_BULK_WAITING - 200 * 1024);
    hand_nack(256, 40);
    CHECK(g_b.result == CTL_BULK_ABORTED);
    hand_end();
    /* BULK_DONE: right, wrong, too early; EXT is ignored; GET has no place here */
    for (int k = 0; k < 6; k++) {
        ctl_stream_t *s = hand_sender(k == 2 ? 3000000 : 100000, 16384);
        if (k == 2) ctl_bulk_pump(&g_b, g_now);
        else hand_run();
        uint8_t h[48];
        memcpy(h, g_b.d.object_hash, 48);
        if (k == 1) h[0] ^= 1;
        static const uint8_t EXT[] = { 8, 0, 0, 0, 0, 0, 0, 3, 0, 1, 7 };
        if (k == 0) hand_msg(EXT, sizeof(EXT));
        CHECK(!g_b.result);
        if (k == 4) hand_msg(m, ctl_bulk_put_end(m, 0, 0, 0));
        else if (k == 5) {
            CHECK(in_data(2, g_in_off, NULL, 0, true) == CTL_OK);
            ctl_bulk_pump(&g_b, g_now);
        }
        else hand_msg(m, ctl_bulk_put_done(m, k == 3 ? CTL_ST_BUSY : CTL_ST_OK, h));
        CHECK(g_b.result == (k == 0 ? CTL_BULK_COMPLETE : CTL_BULK_ABORTED));
        if (k == 3) CHECK(g_b.status == CTL_ST_BUSY);
        if (k == 2 || k == 4) CHECK(s->reset && s->reset_code == CTL_ST_BAD_REQUEST);
        hand_end();
    }
}

/* a receiver against a sender made by hand */
static void bulk_false_senders(void) {
    for (int k = 0; k < 12; k++) {
        uint8_t m[200], chunk[8 + 56 + 16384] = { 0 };
        memset(&D, 0, sizeof(D));
        D.data = calloc(1, 100000);
        D.len = 100000;
        conn_new(true, false);
        ctl_bulk_desc_t want = { .object_type = CTL_BULK_TYPE_TEST, .chunk_size = 16384 }, h = { .object_type = CTL_BULK_TYPE_TEST, .hash_alg = 1, .chunk_size = 16384, .total_len = 40000 };
        CHECK(ctl_bulk_get(&g_b, C, &K, g_now, &want, NULL, 1000000, &D_IO) == CTL_OK);
        out(true);
        g_in_off = 0;
        if (k == 0) h.object_type = 1;
        if (k == 1) h.chunk_size = 32768;
        if (k == 2) h.start_chunk = 1;
        if (k == 3) h.total_len = 1000001;
        ctl_bulk_hdr_put(chunk, CTL_B_CHUNK, 56 + 16384);
        if (k == 4) hand_msg(chunk, 1000);                               /* a chunk before the header */
        else if (k == 5) hand_msg(m, ctl_bulk_put_end(m, CTL_END_COMPLETE, 0, 0));
        else hand_msg(m, ctl_bulk_put_desc(m, CTL_B_HEADER, &h));
        CHECK(k > 5 ? !g_b.result : g_b.result == CTL_BULK_ABORTED && g_b.status == (k == 1 || k == 3 ? CTL_ST_TOO_LARGE : CTL_ST_BAD_REQUEST));
        if (k == 6) {                                                    /* COMPLETE with every chunk missing: a NACK, then the end */
            hand_msg(m, ctl_bulk_put_end(m, CTL_END_COMPLETE, 0, 3));
            ctl_bulk_pump(&g_b, g_now);
            out(true);
            CHECK(!g_b.result && O.data == 8 + 2 + 24);
            hand_msg(m, ctl_bulk_put_end(m, CTL_END_ABORTED, CTL_ST_FAILED, 3));
            CHECK(g_b.result == CTL_BULK_ABORTED && g_b.status == CTL_ST_FAILED && g_b.resume == 0);
        }
        if (k == 7) {
            hand_msg(m, ctl_bulk_put_end(m, CTL_END_COMPLETE, 0, 2));    /* the wrong number of chunks */
            CHECK(g_b.result == CTL_BULK_ABORTED);
        }
        if (k == 8) {                                                    /* an index that does not exist */
            chunk[8 + 7] = 3;
            for (size_t o = 0; o < sizeof(chunk) && !g_b.result; o += 1024) hand_msg(chunk + o, sizeof(chunk) - o < 1024 ? sizeof(chunk) - o : 1024);
            CHECK(g_b.result == CTL_BULK_ABORTED && g_b.status == CTL_ST_BAD_REQUEST && D.writes == 0);
        }
        if (k == 9) {                                                    /* the last chunk first: 0 and 1 are asked for */
            uint8_t c[8 + 56 + 7232] = { 0 };
            ctl_bulk_hdr_put(c, CTL_B_CHUNK, 56 + 7232);
            c[8 + 7] = 2;
            CHECK(ctl_bulk_chunk_hash(C, 2, c + 64, 7232, c + 16) == CTL_OK);
            for (size_t o = 0; o < sizeof(c); o += 1024) hand_msg(c + o, sizeof(c) - o < 1024 ? sizeof(c) - o : 1024);
            ctl_bulk_pump(&g_b, g_now);
            CHECK(!g_b.result && D.writes == 1 && g_b.nagain == 2 && g_b.waiting == 2 * 16384 && g_b.next == 3);
            for (int again = 0; again < 2; again++) for (size_t o = 0; o < sizeof(c); o += 1024) hand_msg(c + o, sizeof(c) - o < 1024 ? sizeof(c) - o : 1024);
            CHECK(!g_b.result && D.writes == 1);                         /* a repeat that nobody asked for is dropped */
        }
        if (k == 10) {                                                   /* the stream ends without BULK_END */
            CHECK(in_data(2, g_in_off, NULL, 0, true) == CTL_OK && ctl_bulk_pump(&g_b, g_now) == CTL_BULK_ABORTED);
        }
        if (k == 11) {
            CHECK(in_reset(2, CTL_ST_DENIED, 200) == CTL_OK && ctl_bulk_pump(&g_b, g_now) == CTL_BULK_ABORTED && g_b.status == CTL_ST_DENIED && ctl_bulk_pump(&g_b, g_now) == CTL_BULK_ABORTED);
        }
        ctl_bulk_free(&g_b);
        conn_end();
        free(D.data);
    }
}

/* ================================================= everything at once over a bad line ================================================= */

static void lossy_rpc(void) {
    for (unsigned loss = 50; loss <= 300; loss += 125) {
        net_new(1000000000, loss, 5000, 20000);
        for (int i = 0; i < 40; i++) {
            uint8_t t[300];
            const size_t n = zone(t, "example.test");
            N.answer = t_rand() % 3 ? 0 : 1 + t_rand() % 50000;
            ctl_peer_budget_init(&N.bud, N.now);
            const unsigned before = N.execs;
            const uint16_t r = call(N.answer ? CTL_OP_STATS : CTL_OP_NOTIFY, t, n);
            CHECK(r == CTL_ST_OK && N.execs == before + 1 && g_body_len == (N.answer ? N.answer + 6 : 18));
        }
        CHECK(!N.end_a && !N.end_b);
        net_end();
    }
    /* nothing arrives any more: both sides give the session up after 120 s, and the memory comes back */
    net_new(1000000000, 0, 500, 0);
    CHECK(call(CTL_OP_STATUS, NULL, 0) == CTL_ST_OK);
    ask(CTL_OP_STATUS, (uint8_t[16]){ 1 }, 5000, NULL, 0);
    N.cut_a = N.cut_b = true;
    net_run(CTL_IDLE_TTL);
    CHECK(ctl_session_expired(&N.a, N.now) && ctl_session_expired(&N.b, N.now));
    net_end();
}

int main(void) {
    ctl_crypto_new(&C);
    CHECK(C);
    printf("test_ctl_transport\n");
    RUN(replay_window);
    RUN(spans);
    RUN(acknowledgements);
    RUN(congestion);
    RUN(stream_numbers);
    RUN(stream_flow);
    RUN(stream_limits_sent);
    RUN(stream_sending);
    RUN(stream_memory);
    RUN(stream_stall);
    RUN(sessions);
    RUN(session_table);
    RUN(rpc_tables);
    RUN(rpc_answer_end);
    RUN(rpc_answers);
    RUN(rpc_idempotence);
    RUN(rpc_deadlines);
    RUN(rpc_cancels);
    RUN(rpc_fairness);
    RUN(bulk_whole);
    RUN(bulk_long_path);
    RUN(bulk_loss);
    RUN(bulk_resume);
    RUN(bulk_go_on);
    RUN(bulk_resume_by_timer);
    RUN(bulk_again);
    RUN(bulk_dry);
    RUN(bulk_slow_object);
    RUN(bulk_free_at_work);
    RUN(bulk_dry_stop);
    RUN(bulk_errors);
    RUN(bulk_refusals);
    RUN(bulk_repeat_limits);
    RUN(bulk_false_senders);
    RUN(lossy_rpc);
    ctl_crypto_free(C);
    printf("PASS: test_ctl_transport\n");
    return 0;
}
