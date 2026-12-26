/*
 * fuzz_ctl_data.c - libFuzzer harness for the data channel of the control protocol: frames, streams, acknowledgements, RPC and bulk transfer
 * (src/ctl/ctl_stream.c, ctl_cc.c, ctl_rpc.c, ctl_bulk.c).  The input is a script of decrypted packets, time and local actions against one session, as
 * a peer with a valid key could cause them.  Besides the memory checks: all memory of the pool comes back at the end, limits are not exceeded, and the
 * packets that are sent can be parsed.
 */
#include "ctl_bulk.h"
#include "ctl_rpc.h"

#include <stdio.h>
#include <stdlib.h>

#define MUST(c) do { if (!(c)) { fprintf(stderr, "line %d: %s\n", __LINE__, #c); abort(); } } while (0)

typedef struct { const uint8_t *p, *end; } in_t;
static unsigned u8(in_t *i) { return i->p < i->end ? *i->p++ : 0; }
static unsigned u16(in_t *i) { const unsigned a = u8(i); return a << 8 | u8(i); }

static ctl_crypto_t *C;
static ctl_session_t S;
static ctl_rpc_t R;
static ctl_pool_t P;
static ctl_call_t *g_held;
static ctl_bulk_t g_bulk[2];
static bool g_bulk_used[2];
static uint8_t g_obj[3 * 16384 + 100];
static unsigned g_dry, g_dice;                   /* so many of 128 calls say AGAIN: the object is not there yet */

static bool waits(void) {
    g_dice = g_dice * 1103515245u + 12345u;
    return (g_dice >> 16) % 128 < g_dry;
}

static void exec(void *arg, ctl_call_t *k, ctl_now_t now, const uint8_t *body, size_t len) {
    (void)arg;
    if (k->op->op == CTL_OP_NOTIFY && !g_held) {
        g_held = k;
        return;
    }
    ctl_rpc_finish(&R, k, now.mono, CTL_ST_OK, body, len < 4096 ? len : 0);
}

static int obj_read(void *arg, uint64_t off, uint8_t *p, size_t n) {
    (void)arg;
    MUST(off + n <= sizeof(g_obj));
    if (waits()) {
        memset(p, 0xee, n);
        return CTL_ERR_AGAIN;
    }
    memcpy(p, g_obj + off, n);
    return CTL_OK;
}
static int obj_write(void *arg, uint64_t off, const uint8_t *p, size_t n) {
    (void)arg;
    MUST(off + n <= sizeof(g_obj));
    if (waits()) return CTL_ERR_AGAIN;
    memcpy(g_obj + off, p, n);
    return CTL_OK;
}
static const ctl_bulk_io_t IO = { obj_read, obj_write, NULL };
static int describe(ctl_bulk_desc_t *d) {        /* (all of it has to be there) */
    const unsigned dry = g_dry;
    g_dry = 0;
    const int r = ctl_bulk_describe(C, &IO, d);
    g_dry = dry;
    return r;
}

static void bulk_streams(uint64_t mono) {
    for (int i = 0; i < CTL_STREAMS; i++) {
        ctl_stream_t *s = &S.conn.st[i];
        ctl_bulk_desc_t d;
        uint8_t type;
        if (!s->used || !ctl_stream_is_bulk(s->id) || ctl_stream_is_mine(&S.conn, s->id) || s->discard || s->reset || s->rx_reset || s->tx_fin || s->rx_base) continue;
        const int r = ctl_bulk_first(&S.conn, s, &type, &d), at = g_bulk_used[0] ? 1 : 0;
        if (r == 0) continue;
        if (r < 0) {
            ctl_stream_reset(&S.conn, s, CTL_ST_BAD_REQUEST);
            ctl_stream_stop(&S.conn, s, CTL_ST_BAD_REQUEST);
            continue;
        }
        int ok = CTL_ERR;
        if (type == CTL_B_GET) {
            d.total_len = sizeof(g_obj);
            if (d.chunk_size == 16384 && describe(&d) == CTL_OK && !g_bulk_used[at]) ok = ctl_bulk_give(&g_bulk[at], C, &S.conn, s, mono, &d, &IO);
        } else if (!g_bulk_used[at]) {
            d.start_chunk = 0;
            ok = ctl_bulk_take(&g_bulk[at], C, &S.conn, s, mono, &d, sizeof(g_obj), &IO);
        }
        if (ok == CTL_OK) g_bulk_used[at] = true;
        else ctl_bulk_refuse(&S.conn, s, mono, type, CTL_ST_TOO_LARGE, 16384);
    }
    for (int i = 0; i < 2; i++) {
        if (!g_bulk_used[i] || ctl_bulk_pump(&g_bulk[i], mono) == CTL_BULK_RUNNING) continue;
        ctl_bulk_free(&g_bulk[i]);
        g_bulk_used[i] = false;
    }
}

static void send_all(uint64_t mono, unsigned most) {
    uint8_t p[CTL_DATA_PLAIN_MAX];
    ctl_sent_t w;
    bool el;
    size_t n;
    for (unsigned i = 0; i < most && (n = ctl_conn_build(&S.conn, mono, p, sizeof(p), &w, &el)) > 0; i++) {
        size_t off = 0;
        ctl_frame_t f;
        int r;
        while ((r = ctl_frame_next(p, n, &off, &f)) == 1) {}
        MUST(r == 0 && n <= sizeof(p));
        ctl_conn_sent(&S.conn, mono, S.conn.next_pn, n + CTL_DATA_OVERHEAD, &w, el);
        MUST(S.conn.cc.n <= CTL_CC_RECORDS && S.conn.tx[0].used <= S.conn.tx[0].limit && S.conn.tx[1].used <= S.conn.tx[1].limit);
    }
}

/* one packet: raw bytes, or a frame whose fields are small numbers, so that they fit to what is open */
static size_t packet(in_t *in, uint8_t *p, size_t cap) {
    const unsigned kind = u8(in);
    const uint32_t id = u8(in) % 40;
    size_t n = 0;
    switch (kind % 9) {
    case 0:
        for (size_t want = u16(in) % cap; n < want && in->p < in->end; n++) p[n] = (uint8_t)u8(in);
        return n;
    case 1: {
        const uint64_t off = u16(in);
        const size_t len = u8(in) % 200;
        n = ctl_put_stream_hdr(p, cap, id, off, len, kind & 128);
        for (size_t i = 0; i < len; i++) p[n + i] = (uint8_t)u8(in);
        return n + len;
    }
    case 2: {                                                            /* a request in one piece */
        ctl_env_t e = { .kind = CTL_RPC_REQUEST, .deadline_ms = 1000 + u8(in), .body_len = u8(in) };
        const ctl_op_t *o = NULL;
        for (unsigned k = u8(in); !o; k++) o = ctl_op_find((uint16_t)((k >> 4 & 3) << 8 | (k & 15)));
        e.op = o->op;
        e.request_id[0] = (uint8_t)u8(in) & 3;
        n = ctl_put_stream_hdr(p, cap, id & ~2u, 0, CTL_ENV_LEN + e.body_len, true);
        ctl_env_put(p + n, &e);
        n += CTL_ENV_LEN;
        for (uint32_t i = 0; i < e.body_len; i++) p[n++] = (uint8_t)u8(in);
        return n;
    }
    case 3: {                                                            /* the start of a transfer */
        ctl_bulk_desc_t d = { .object_type = CTL_BULK_TYPE_TEST, .hash_alg = 1, .chunk_size = 16384u << u8(in) % 3, .total_len = u16(in), .start_chunk = u8(in) % 5 };
        const uint8_t type = kind & 128 ? CTL_B_PUT : CTL_B_GET;
        uint8_t m[200];
        const size_t len = ctl_bulk_put_desc(m, type, &d);
        n = ctl_put_stream_hdr(p, cap, id | 2u, 0, len, false);
        memcpy(p + n, m, len);
        return n + len;
    }
    case 4: {
        const uint64_t top = S.conn.next_pn;
        const unsigned back = u8(in), len = 1 + u8(in);
        const ctl_ack_t a = { .largest = top > back ? top - 1 - back : 0, .first_len = top > back && len <= top - back ? len : 1 };
        return ctl_put_ack(p, cap, &a);
    }
    case 5: return ctl_put_reset(p, cap, id, CTL_ST_FAILED, u16(in));
    case 6: return ctl_put_stop(p, cap, id, CTL_ST_BUSY);
    case 7: return kind & 128 ? ctl_put_max_data(p, cap, id & 1, 256u * u16(in)) : ctl_put_max_stream(p, cap, id, 256u * u16(in));
    default: return ctl_put_ping(p, cap);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    in_t in = { data, data + size };
    if (size < 2 || size > 8192) return 0;
    if (!C) ctl_crypto_new(&C);
    MUST(C);
    ctl_now_t now = { 100 * CTL_SEC, 1700000000 * CTL_SEC };
    const uint8_t first = u8(&in);
    const bool initiator = first & 1;
    g_dry = first >> 1;
    g_dice = first;
    ctl_params_t mine, theirs;
    ctl_traffic_t t;
    ctl_peer_budget_t b;
    uint64_t pn = 0;
    memset(&t, 0, sizeof(t));
    ctl_params_default(&mine, !initiator, 1);
    ctl_params_default(&theirs, initiator, 2);
    ctl_pool_init(&P, 1000000000, now.mono);
    ctl_peer_budget_init(&b, now.mono);
    g_held = NULL;
    MUST(ctl_rpc_init(&R, C, exec, NULL) == CTL_OK && ctl_session_init(&S, initiator, 1, initiator ? NULL : &P, &t, &mine, &theirs, now.mono, 10000, 1000) == CTL_OK);
    if (!initiator) ctl_rpc_attach(&R, &S);
    S.enroll = false;
    while (in.p < in.end && !S.conn.closed) {
        uint8_t p[CTL_DATA_PLAIN_RX_MAX];
        const unsigned op = u8(&in);
        uint32_t st;
        const uint8_t id[CTL_REQID_LEN] = { (uint8_t)op };
        switch (op % 12) {
        default: {
            const size_t n = packet(&in, p, sizeof(p));
            uint8_t *q = malloc(n ? n : 1);
            MUST(q);
            memcpy(q, p, n);
            (void)ctl_conn_rx(&S.conn, now.mono, pn++, q, n);
            free(q);
            break;
        }
        case 6: now.mono += u16(&in); break;
        case 7: now.mono += (uint64_t)u16(&in) * CTL_MSEC; break;
        case 8: send_all(now.mono, 1 + u8(&in) % 64); break;
        case 9: pn += u8(&in); break;
        case 10:
            if (g_held) ctl_rpc_finish(&R, g_held, now.mono, CTL_ST_OK, NULL, 0);
            g_held = NULL;
            break;
        case 11:
            if (!initiator) break;
            if (op & 128) (void)ctl_rpc_send(&S.conn, now.mono, CTL_OP_STATUS, id, 1000, g_obj, 0, &st);
            else if (!g_bulk_used[0]) {
                ctl_bulk_desc_t d = { .object_type = CTL_BULK_TYPE_TEST, .chunk_size = 16384, .total_len = sizeof(g_obj) };
                if (op & 64) g_bulk_used[0] = ctl_bulk_get(&g_bulk[0], C, &S.conn, now.mono, &d, NULL, sizeof(g_obj), &IO) == CTL_OK;
                else g_bulk_used[0] = describe(&d) == CTL_OK && ctl_bulk_put(&g_bulk[0], C, &S.conn, now.mono, &d, &IO) == CTL_OK;
            }
            break;
        }
        ctl_conn_tick(&S.conn, now.mono);
        if (!initiator) {
            ctl_rpc_serve(&R, &S, &b, CTL_R_ALL, now);
            ctl_rpc_tick(&R, now);
        } else {
            for (int i = 0; i < CTL_STREAMS; i++) {
                ctl_env_t e;
                const uint8_t *body;
                uint16_t code;
                if (S.conn.st[i].used && !ctl_stream_is_bulk(S.conn.st[i].id) && ctl_rpc_recv(&S.conn, S.conn.st[i].id, &e, &body, &code) == 1) ctl_rpc_recv_done(&S.conn, S.conn.st[i].id, &e);
            }
        }
        bulk_streams(now.mono);
        (void)ctl_conn_deadline(&S.conn, now.mono);
        MUST(S.conn.rx[0].sum <= S.conn.rx[0].limit && S.conn.rx[1].sum <= S.conn.rx[1].limit);
    }
    send_all(now.mono, 1);                                               /* the CLOSE */
    for (int i = 0; i < 2; i++) {
        if (g_bulk_used[i]) ctl_bulk_free(&g_bulk[i]);
        g_bulk_used[i] = false;
    }
    ctl_session_free(&S);
    ctl_rpc_free(&R);
    MUST(P.small == 0 && P.large == 0 && P.recv_bulk == 0 && P.recv_peer[1] == 0 && P.small_peer[1] == 0 && P.large_peer[1] == 0);
    return 0;
}
