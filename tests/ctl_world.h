#ifndef CTL_WORLD_H
#define CTL_WORLD_H

/*
 * ctl_world.h - a responder and its clients in one process, for the tests of the state machines: a clock that the test moves, a network that
 * loses what the test wants, and a disk (peers, server.key, replay) that survives a restart and can fail.
 */
#pragma GCC diagnostic ignored "-Wunused-function"                    /* each user needs a part of this */
#include "ctl_fake_pq.h"
#include "ctl_hs.h"
#include "ctl_test.h"

typedef struct {
    char name[CTL_NAME_LEN];
    uint8_t pk[2][CTL_PK_LEN], locator[2][CTL_LOCATOR_LEN];
    ctl_peer_load_t load;
} w_peer_t;

typedef struct {
    w_peer_t peer[8];
    unsigned npeers;
    uint8_t revoked[16][CTL_HASH_LEN];
    unsigned nrevoked;
    uint8_t seed[2][CTL_SIGSEED_LEN];
    bool have_next;
    uint8_t replay[CTL_REPLAY_FILE];
} w_disk_t;

typedef struct {
    bool to_server;
    ctl_addr_t src, dst;
    size_t len;
    uint8_t d[CTL_DGRAM_RX_MAX];
} w_dgram_t;

typedef struct {
    bool used, up;                               /* up: s is a session */
    ctl_init_t in;
    ctl_session_t s;
    ctl_addr_t addr;
    ctl_sigkey_t key;
    uint64_t last_sent;
    bool store_fails;
    uint8_t body[CTL_RPC_RESP_MAX];              /* of the last answer */
    size_t body_len;
    unsigned progress;                           /* answers with MORE */
} w_client_t;

#define W_QUEUE 4096
#define W_CLIENTS 8
static struct {
    ctl_crypto_t *c;
    ctl_resp_t *r;
    ctl_now_t now;
    ctl_addr_t server;
    w_disk_t disk;
    w_client_t cl[W_CLIENTS];
    w_dgram_t q[W_QUEUE];
    unsigned qh, qn;
    uint64_t to_client, to_server;               /* datagrams handed to the network */
    uint64_t to[W_CLIENTS];                      /* the same, for each client */
    int peers_fail, server_fail, replay_fail;    /* this many of the next writes fail; -1: all */
    unsigned peers_writes, replay_writes;
    bool (*lose)(const w_dgram_t *g);            /* true: the datagram is lost */
    bool refuse_all;                             /* allow-from */
    unsigned logs[4];
    char last_log[300];
    unsigned execs;
    ctl_call_t *held;                            /* an operation that waits for the test */
    bool hold;
} W;

static bool w_fails(int *n) {
    if (*n == 0) return false;
    if (*n > 0) --*n;
    return true;
}

static void w_queue(bool to_server, const ctl_addr_t *src, const ctl_addr_t *dst, const uint8_t *d, size_t len) {
    if (to_server) W.to_server++;
    else W.to_client++;
    for (int i = 0; i < W_CLIENTS; i++) W.to[i] += !to_server && ctl_addr_eq(&W.cl[i].addr, dst);
    CHECK(len > 0 && len <= CTL_DGRAM_MAX);
    w_dgram_t g = { .to_server = to_server, .src = *src, .dst = *dst, .len = len };
    memcpy(g.d, d, len);
    if (W.lose && W.lose(&g)) return;
    if (W.qn == W_QUEUE) return;
    W.q[(W.qh + W.qn++) % W_QUEUE] = g;
}

static void w_server_send(void *arg, const ctl_addr_t *to, const ctl_addr_t *from, const uint8_t *d, size_t len) {
    (void)arg;
    w_queue(false, from, to, d, len);
}

static void w_client_send(void *arg, const ctl_addr_t *to, const ctl_addr_t *from, const uint8_t *d, size_t len) {
    (void)arg;
    w_queue(true, from, to, d, len);
}

static bool w_allowed(void *arg, const ctl_addr_t *src) {
    (void)arg;
    (void)src;
    return !W.refuse_all;
}

/* `peers`: a copy of what the responder has in memory at this moment */
static int w_save_peers(void *arg) {
    (void)arg;
    W.peers_writes++;
    if (w_fails(&W.peers_fail)) return CTL_ERR;
    W.disk.npeers = 0;
    for (unsigned i = 0; i < CTL_PEERS; i++) {
        const ctl_peer_t *p = &W.r->peer[i];
        if (!p->used) continue;
        CHECK(W.disk.npeers < 8);
        w_peer_t *o = &W.disk.peer[W.disk.npeers++];
        memset(o, 0, sizeof(*o));
        memcpy(o->name, p->name, sizeof(o->name));
        o->load.name = o->name;
        o->load.rights = p->rights;
        o->load.next_acked = p->next_acked;
        for (int k = 0; k < 2; k++) {
            memcpy(o->pk[k], p->key[k].pk, CTL_PK_LEN);
            o->load.key[k].state = p->state[k];
            o->load.key[k].since = p->since[k];
            o->load.key[k].pk = o->pk[k];
        }
        unsigned n = 0;
        for (unsigned l = 0; l < CTL_LOCATORS; l++) {
            const ctl_loc_t *x = &W.r->loc[l];
            if (!x->used || x->peer != i) continue;
            CHECK(n < 2);                        /* 10.2: a peer has at most two locators */
            memcpy(o->locator[n], x->locator, CTL_LOCATOR_LEN);
            o->load.loc[n].used = true;
            o->load.loc[n].key = x->key;
            o->load.loc[n].server = x->server;
            o->load.loc[n].locator = o->locator[n];
            if (x->replay >= 0) {
                const ctl_replay_rec_t *e = &W.r->replay.rec[x->replay];
                o->load.loc[n].nblocks = e->nblocks;
                memcpy(o->load.loc[n].block, e->block, sizeof(e->block));
            }
            n++;
        }
    }
    W.disk.nrevoked = W.r->nrevoked;
    for (unsigned i = 0; i < W.r->nrevoked; i++) memcpy(W.disk.revoked[i], W.r->revoked[i], CTL_HASH_LEN);
    return CTL_OK;
}

static int w_save_server(void *arg, const uint8_t *seed, const uint8_t *next) {
    (void)arg;
    if (w_fails(&W.server_fail)) return CTL_ERR;
    memcpy(W.disk.seed[0], seed, CTL_SIGSEED_LEN);
    W.disk.have_next = next != NULL;
    if (next) memcpy(W.disk.seed[1], next, CTL_SIGSEED_LEN);
    return CTL_OK;
}

static int w_write_replay(void *arg, size_t off, const uint8_t rec[CTL_REPLAY_REC]) {
    (void)arg;
    W.replay_writes++;
    CHECK(off % CTL_REPLAY_REC == 0 && off + CTL_REPLAY_REC <= CTL_REPLAY_FILE);
    if (w_fails(&W.replay_fail)) return CTL_ERR;
    memcpy(W.disk.replay + off, rec, CTL_REPLAY_REC);
    return CTL_OK;
}

static void w_exec(void *arg, ctl_call_t *k, ctl_now_t now, const uint8_t *body, size_t len) {
    (void)arg;
    uint8_t t[64];
    size_t o = 0;
    ctl_tlv_t z;
    W.execs++;
    if (W.hold) {
        W.held = k;
        return;
    }
    if (ctl_tlv_find(body, len, CTL_T_ZONE, &z)) ctl_tlv_put(t, sizeof(t), &o, CTL_T_TEXT, z.val, z.len < 50 ? z.len : 50);
    ctl_rpc_finish(&W.r->rpc, k, now.mono, CTL_ST_OK, t, o);
}

static void w_log(void *arg, int level, const char *text) {
    (void)arg;
    W.logs[level]++;
    snprintf(W.last_log, sizeof(W.last_log), "%s", text);
}

static const ctl_resp_cb_t W_CB = { .send = w_server_send, .allowed = w_allowed, .save_peers = w_save_peers, .save_server = w_save_server,
                                    .write_replay = w_write_replay, .exec = w_exec, .log = w_log };

static void w_advance(uint64_t us) {
    W.now.mono += us;
    W.now.wall += us;
}

/* starts the responder from the disk; returns how many locators went into recovery */
static unsigned w_start(void) {
    CHECK(ctl_resp_new(&W.r, W.c, &W_CB, "ns1", W.disk.seed[0], W.disk.have_next ? W.disk.seed[1] : NULL, 100000000, CTL_MSEC, W.now) == CTL_OK);
    for (unsigned i = 0; i < W.disk.npeers; i++) CHECK(ctl_resp_load_peer(W.r, &W.disk.peer[i].load, W.now) >= 0);
    for (unsigned i = 0; i < W.disk.nrevoked; i++) CHECK(ctl_resp_load_revoked(W.r, W.disk.revoked[i]) == CTL_OK);
    return ctl_resp_load_replay(W.r, W.disk.replay, sizeof(W.disk.replay), W.now);
}

static void w_stop(void) {
    ctl_resp_free(W.r);
    W.r = NULL;
    W.qn = 0;
}

static void w_client_free(w_client_t *k) {
    if (k->up) ctl_session_free(&k->s);
    ctl_init_free(&k->in);
    ctl_sig_free(&k->key);
    memset(k, 0, sizeof(*k));
}

static void w_end(void) {
    for (int i = 0; i < W_CLIENTS; i++) w_client_free(&W.cl[i]);
    w_stop();
    ctl_crypto_t *c = W.c;
    memset(&W, 0, sizeof(W));
    W.c = c;
}

/* an empty server */
static void w_begin(void) {
    W.now = (ctl_now_t){ 1000 * CTL_SEC, 1800000000ULL * CTL_SEC };
    W.server = (ctl_addr_t){ .family = 4, .addr = { 192, 0, 2, 1 }, .port = 953 };
    t_fill(W.disk.seed[0], CTL_SIGSEED_LEN);
    CHECK(w_start() == 0);
}

static int w_store_last(void *arg, uint64_t ts) {
    (void)arg;
    for (int i = 0; i < W_CLIENTS; i++) {
        w_client_t *k = &W.cl[i];
        if (!k->used || &k->in != (ctl_init_t *)arg) continue;
        if (k->store_fails) return CTL_ERR;
        k->last_sent = ts;
    }
    return CTL_OK;
}

/* client i with a new key and its own address */
static w_client_t *w_client(int i) {
    w_client_t *k = &W.cl[i];
    uint8_t seed[CTL_SIGSEED_LEN];
    w_client_free(k);
    k->used = true;
    k->addr = (ctl_addr_t){ .family = 4, .addr = { 198, 51, 100, (uint8_t)(10 + i) }, .port = (uint16_t)(40000 + i) };
    t_fill(seed, sizeof(seed));
    CHECK(ctl_sig_from_seed(W.c, seed, &k->key) == CTL_OK);
    return k;
}

static void w_wire(w_client_t *k) {
    if (k->up) ctl_session_free(&k->s);
    k->up = false;
    k->in.remote = W.server;
    k->in.local = k->addr;
    k->in.last_sent = k->last_sent;
    k->in.save_last_sent = w_store_last;
    k->in.send = w_client_send;
    k->in.arg = &k->in;
}

static void w_connect_with(w_client_t *k, const ctl_sigkey_t *self, const uint8_t *server_pk, const uint8_t *locator) {
    ctl_init_free(&k->in);
    CHECK(ctl_init_connect(&k->in, W.c, self, server_pk, locator) == CTL_OK);
    w_wire(k);
}

/* the peer as an operator who carries keys by hand would make it; its first locator is in the disk copy */
static w_client_t *w_peer(int i, const char *name, uint32_t rights) {
    w_client_t *k = w_client(i);
    uint8_t loc[CTL_LOCATOR_LEN];
    t_fill(loc, sizeof(loc));
    const ctl_peer_load_t p = { .name = name, .rights = rights, .key[0] = { .state = CTL_KEY_ACTIVE, .pk = k->key.pk }, .loc[0] = { .used = true, .locator = loc } };
    const int at = ctl_resp_load_peer(W.r, &p, W.now), rec = ctl_replay_create(&W.r->replay, loc);
    CHECK(at >= 0 && rec >= 0);
    for (int l = 0; l < CTL_LOCATORS; l++) if (W.r->loc[l].used && W.r->loc[l].replay < 0) W.r->loc[l].replay = rec;
    CHECK(w_save_peers(NULL) == CTL_OK);
    W.peers_writes = 0;
    w_connect_with(k, &k->key, W.r->server[0].pk, loc);
    return k;
}

/* one datagram from the network to its receiver */
static bool w_deliver(void) {
    if (!W.qn) return false;
    static w_dgram_t g;
    g = W.q[W.qh];
    W.qh = (W.qh + 1) % W_QUEUE;
    W.qn--;
    if (g.to_server) {
        if (W.r) ctl_resp_datagram(W.r, W.now, &g.src, &g.dst, g.d, g.len);
        return true;
    }
    for (int i = 0; i < W_CLIENTS; i++) {
        w_client_t *k = &W.cl[i];
        if (!k->used || !ctl_addr_eq(&k->addr, &g.dst)) continue;
        if (k->up && g.d[0] == CTL_DATA) ctl_session_rx(W.c, &k->s, W.now.mono, &g.src, g.d, g.len);
        else if (!k->up && ctl_init_datagram(&k->in, W.now, &g.src, g.d, g.len) == 1) {
            CHECK(ctl_init_session(&k->in, &k->s, W.now, CTL_MSEC) == CTL_OK);
            k->up = true;
        }
    }
    return true;
}

static void w_clients_flush(void) {
    uint8_t d[CTL_DGRAM_MAX];
    size_t n;
    for (int i = 0; i < W_CLIENTS; i++) {
        w_client_t *k = &W.cl[i];
        if (!k->up) continue;
        ctl_conn_tick(&k->s.conn, W.now.mono);
        for (int j = 0; j < 64 && (n = ctl_session_tx(W.c, &k->s, W.now.mono, d)) > 0; j++) w_queue(true, &k->addr, &W.server, d, n);
    }
}

/* everything that happens in `us`, in steps of `step` */
static void w_run_step(uint64_t us, uint64_t step) {
    for (uint64_t t = 0; t < us; t += step) {
        w_clients_flush();
        while (w_deliver()) {}
        w_clients_flush();
        if (W.r) ctl_resp_tick(W.r, W.now);
        while (w_deliver()) {}
        w_advance(step);
    }
}
static void w_run(uint64_t us) { w_run_step(us, 5 * CTL_MSEC); }

/* one attempt from its first datagram: true when a session exists afterwards */
static bool w_handshake(w_client_t *k) {
    uint64_t ahead;
    CHECK(ctl_init_tick(&k->in, W.now, &ahead) == CTL_OK);
    while (w_deliver()) {}
    w_clients_flush();                           /* the PING that confirms */
    while (w_deliver()) {}
    return k->up;
}

/* a request and its final answer; 0xffff: the stream was reset, 0xfffe: no answer within 5 s */
static uint16_t w_call_id(w_client_t *k, uint16_t op, const uint8_t id[CTL_REQID_LEN], const uint8_t *tlv, size_t len) {
    uint32_t st;
    ctl_env_t e;
    const uint8_t *b;
    uint16_t status;
    k->progress = 0;
    CHECK(ctl_rpc_send(&k->s.conn, W.now.mono, op, id, 10000, tlv, len, &st) == CTL_OK);
    for (int i = 0; i < 1000; i++) {
        w_run(5 * CTL_MSEC);
        const int r = ctl_rpc_recv(&k->s.conn, st, &e, &b, &status);
        if (r < 0) return 0xffff;
        if (r == 0) continue;
        CHECK(e.op == op && memcmp(e.request_id, id, CTL_REQID_LEN) == 0);
        if (e.flags & CTL_RPC_MORE) {
            k->progress++;
            ctl_rpc_recv_done(&k->s.conn, st, &e);
            continue;
        }
        memcpy(k->body, b, k->body_len = e.body_len);
        ctl_rpc_recv_done(&k->s.conn, st, &e);
        w_run(5 * CTL_MSEC);
        return status;
    }
    return 0xfffe;
}
static uint16_t w_call(w_client_t *k, uint16_t op, const uint8_t *tlv, size_t len) {
    uint8_t id[CTL_REQID_LEN];
    t_fill(id, sizeof(id));
    return w_call_id(k, op, id, tlv, len);
}

#endif
