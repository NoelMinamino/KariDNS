/*
 * fuzz_ctl_hs.c - libFuzzer harness for the handshake, enrollment, rotation and replay state of the control channel (src/ctl/ctl_hs.c and what it
 * uses).  The input is a script: clients start handshakes, datagrams are lost, repeated, held back and changed (with a valid tag, as somebody
 * with both public keys can make one, or without), the clocks move, root enrolls, approves, revokes and rotates, writes fail, and the server
 * restarts.  ML-KEM and ML-DSA are the toys of tests/ctl_fake_pq.h, so a handshake costs microseconds and every libcrypto will do.
 *
 * Besides the memory checks: a changed handshake message never makes a session, a session is one that both sides agree on, and what was
 * written to disk can always be loaded again.
 */
#include "../ctl_world.h"

typedef struct { const uint8_t *p, *end; } in_t;
static unsigned u8(in_t *i) { return i->p < i->end ? *i->p++ : 0; }
static unsigned u16(in_t *i) { const unsigned a = u8(i); return a << 8 | u8(i); }

static char g_code[CTL_CODE_TEXT];
static w_dgram_t g_held;

/* the datagram at the head of the queue, changed */
static void change(in_t *in, bool tagged) {
    if (!W.qn) return;
    w_dgram_t *g = &W.q[W.qh];
    const unsigned at = u16(in), n = 1 + u8(in) % 8;
    for (unsigned i = 0; i < n; i++) g->d[(at + i) % g->len] ^= (uint8_t)u8(in);
    ctl_frag_t f;
    if (!tagged || ctl_frag_parse(g->d, g->len, &f) != CTL_OK) return;
    const uint8_t *key = NULL;
    if (W.r->win.open && memcmp(f.locator, W.r->win.keys.eid, CTL_LOCATOR_LEN) == 0) key = g->to_server ? W.r->win.keys.ftk.i2r : W.r->win.keys.ftk.r2i;
    for (int l = 0; l < CTL_LOCATORS && !key; l++) if (W.r->loc[l].used && memcmp(f.locator, W.r->loc[l].locator, CTL_LOCATOR_LEN) == 0) key = g->to_server ? W.r->loc[l].ftk.i2r : W.r->loc[l].ftk.r2i;
    if (key) (void)ctl_tag_put(W.c, key, g->d, f.signed_len);
}

static void raw(in_t *in, w_client_t *k) {
    uint8_t d[CTL_DGRAM_RX_MAX];
    size_t n = u16(in) % sizeof(d);
    memset(d, 0, sizeof(d));
    for (size_t i = 0; i < n && in->p < in->end; i++) d[i] = (uint8_t)u8(in);
    if (n) ctl_resp_datagram(W.r, W.now, &k->addr, &W.server, d, n);
    if (n && k->used && !k->up) CHECK(ctl_init_datagram(&k->in, W.now, &W.server, d, n) != 1);
}

static void root(in_t *in, w_client_t *k) {
    static const char *const NAMES[] = { "a", "b", "c" };
    const char *name = NAMES[u8(in) % 3];
    unsigned left;
    uint64_t locked;
    switch (u8(in) % 9) {
    case 0: (void)ctl_resp_enroll(W.r, W.now, name, CTL_R_READ, 1 + u8(in) % 10, u8(in) % 4 == 0 ? k->key.h : NULL, NULL, g_code); break;
    case 1: (void)ctl_resp_approve(W.r, W.now, name, k->key.h); break;
    case 2: (void)ctl_resp_cancel(W.r, W.now); break;
    case 3: if (u8(in) % 4 == 0) (void)ctl_resp_revoke(W.r, name); break;
    case 4: (void)ctl_resp_reset_clock(W.r, W.now, name, &locked); break;
    case 5: (void)ctl_resp_rotate_server(W.r, u8(in) & 1); break;
    case 6: (void)ctl_resp_rotate_finish(W.r, W.now, u8(in) & 1, &left); break;
    case 7: W.peers_fail = (int)(u8(in) % 3); break;
    default: W.replay_fail = (int)(u8(in) % 3); break;
    }
}

static void client(in_t *in, w_client_t *k) {
    uint64_t ahead;
    uint32_t st;
    uint8_t id[CTL_REQID_LEN] = { (uint8_t)u8(in) };
    static uint8_t rot[CTL_ROTATE_TLVS];
    switch (u8(in) % 7) {
    case 0:
    case 1: if (k->in.self) (void)ctl_init_tick(&k->in, W.now, &ahead); break;
    case 2:                                                              /* a peer that exists, by a locator that the server has */
        for (unsigned i = 0; i < W.disk.npeers; i++) for (int l = 0; l < 2; l++) {
            const w_peer_t *p = &W.disk.peer[i];
            if (!p->load.loc[l].used || memcmp(p->pk[p->load.loc[l].key], k->key.pk, CTL_PK_LEN) != 0) continue;
            w_connect_with(k, &k->key, W.r->server[p->load.loc[l].server].pk, p->locator[l]);
        }
        break;
    case 3:
        if (!g_code[0]) break;
        ctl_init_free(&k->in);
        CHECK(ctl_init_enroll(&k->in, W.c, &k->key, g_code, "n") == CTL_OK);
        w_wire(k);
        break;
    case 4: if (k->up) (void)ctl_rpc_send(&k->s.conn, W.now.mono, (uint16_t)(u8(in) & 1 ? CTL_OP_HELLO : CTL_OP_ENROLL_CONFIRM), id, 1000 + u16(in), NULL, 0, &st); break;
    case 5:
        if (k->up && ctl_rotate_request(W.c, &k->s, &k->key, &W.cl[u8(in) % 3].key, W.r->server[0].h, rot) == CTL_OK) {
            if (u8(in) & 1) rot[u16(in) % sizeof(rot)] ^= 1;
            (void)ctl_rpc_send(&k->s.conn, W.now.mono, CTL_OP_KEY_ROTATE, id, 5000, rot, sizeof(rot), &st);
        }
        break;
    default: if (k->up) (void)ctl_rpc_send(&k->s.conn, W.now.mono, CTL_OP_KEY_NEXT_ACK, id, 5000, NULL, 0, &st); break;
    }
}

static void agree(void) {
    for (int i = 0; i < 3; i++) {
        const w_client_t *k = &W.cl[i];
        if (!k->up || !W.r) continue;
        const ctl_session_t *s = ctl_sesstab_find(&W.r->sess, k->s.peer_index);
        if (s && s->peer_index == k->s.my_index) CHECK(memcmp(s->exp, k->s.exp, sizeof(s->exp)) == 0 && memcmp(s->rx_key, k->s.tx_key, sizeof(s->rx_key)) == 0);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    in_t in = { data, data + size };
    if (size < 2 || size > 4096) return 0;
    if (!W.c) ctl_crypto_new(&W.c);
    CHECK(W.c);
    t_fake_pq = true;
    g_code[0] = 0;
    g_held.len = 0;
    w_begin();
    w_peer(0, "a", CTL_R_READ);
    w_client(1);
    w_wire(&W.cl[1]);
    w_client(2);
    w_wire(&W.cl[2]);
    while (in.p < in.end) {
        const unsigned op = u8(&in);
        w_client_t *k = &W.cl[(op >> 5) % 3];
        switch (op & 31) {
        case 0: case 1: case 2: case 3: w_deliver(); break;
        case 4: case 5: for (int i = 0; i < 40 && w_deliver(); i++) {} break;
        case 6: if (W.qn) W.qh = (W.qh + 1) % W_QUEUE, W.qn--; break;
        case 7: if (W.qn) g_held = W.q[W.qh]; break;
        case 8: if (g_held.len && W.qn < W_QUEUE) W.q[(W.qh + W.qn++) % W_QUEUE] = g_held; break;
        case 9: change(&in, true); break;
        case 10: change(&in, false); break;
        case 11: raw(&in, k); break;
        case 12: w_advance((uint64_t)u16(&in) * CTL_MSEC); break;
        case 13: w_advance((uint64_t)u16(&in) * CTL_SEC); break;
        case 14: W.now.wall += ((uint64_t)u16(&in) - 32768) * CTL_MSEC * 10; break;
        case 15: ctl_resp_tick(W.r, W.now); break;
        case 16: w_clients_flush(); break;
        case 17:
            w_stop();
            if (u8(&in) & 1) W.disk.replay[u16(&in) % sizeof(W.disk.replay)] ^= 1;
            (void)w_start();
            break;
        case 18: case 19: case 20: case 21: root(&in, k); break;
        default: client(&in, k); break;
        }
        agree();
    }
    w_end();
    return 0;
}
