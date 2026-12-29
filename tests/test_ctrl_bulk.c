/*
 * test_ctrl_bulk.c - the bulk transfers of `karidns-ctrl serve` (src/ctrld/ctrl_bulk_reg.c) with a whole responder and its clients (ctl_world.h): what is refused and why, and above all
 * the life of a transfer.  Every object is freed in end(), and every session in all the ways in which one ends, so a transfer that outlives either is an error of AddressSanitizer.
 */
#include "ctl_world.h"
#include "ctrl_bulk_reg.h"

enum { CHUNK = 16384, TYPE = CTL_BULK_TYPE_TEST, R_GET = 0x100, R_PUT = 0x200 };

typedef struct { uint8_t *data; size_t len; } obj_t;
static ctrl_bulk_reg_t G;
static uint32_t g_rights;                        /* of every peer */
static struct {
    unsigned opened, ended, open;
    ctl_bulk_result_t result;
    uint64_t resume, have;
    char peer[64];
    bool again;                                  /* the objects say AGAIN */
    unsigned reads;                              /* for a transfer, not for the description */
    uint8_t last[40 * CHUNK];                    /* the content of the object that came last */
    uint8_t kept[40 * CHUNK];
} T;

static int o_read(void *arg, uint64_t off, uint8_t *p, size_t n) {
    const obj_t *const o = arg;
    CHECK(off + n <= o->len);
    if (T.again) return CTL_ERR_AGAIN;
    memcpy(p, o->data + off, n);
    T.reads++;
    return CTL_OK;
}
static int o_write(void *arg, uint64_t off, const uint8_t *p, size_t n) {
    obj_t *const o = arg;
    CHECK(off + n <= o->len);
    if (T.again) return CTL_ERR_AGAIN;
    memcpy(o->data + off, p, n);
    return CTL_OK;
}

static obj_t *obj_new(size_t len) {
    obj_t *const o = malloc(sizeof(*o));
    CHECK(o);
    o->len = len;
    CHECK((o->data = calloc(1, len + 1)) != NULL);
    T.opened++;
    T.open++;
    return o;
}

/* id[0]: its length in chunks, or an error; id[1]: the size of its chunks, 1 is too large */
static int t_get(void *arg, const char *peer, const uint8_t id[CTL_HASH_LEN], ctl_bulk_desc_t *d, ctl_bulk_io_t *io, void **obj) {
    CHECK(arg == &T);
    snprintf(T.peer, sizeof(T.peer), "%s", peer);
    if (id[0] == 0xff) return CTL_ERR_NOT_FOUND;
    if (id[0] == 0xfe) return CTL_ERR_BUSY;
    if (id[0] == 0xfd) return CTL_ERR_IO;
    obj_t *const o = obj_new((size_t)id[0] * CHUNK);
    for (size_t i = 0; i < o->len; i++) o->data[i] = (uint8_t)(i * 7 + i / 251 + id[0]);
    *io = (ctl_bulk_io_t){ o_read, NULL, o };
    *obj = o;
    d->chunk_size = id[1] ? 1048576 : CHUNK;
    d->total_len = o->len;
    const bool again = T.again;
    T.again = false;
    CHECK(ctl_bulk_describe(W.c, io, d) == CTL_OK);
    T.again = again;
    T.reads = 0;
    return CTL_OK;
}

static int t_put(void *arg, const char *peer, const ctl_bulk_desc_t *d, ctl_bulk_io_t *io, void **obj, uint64_t *have) {
    CHECK(arg == &T);
    snprintf(T.peer, sizeof(T.peer), "%s", peer);
    if (d->object_id[0] == 0xfe) return CTL_ERR_BUSY;
    obj_t *const o = obj_new((size_t)d->total_len);
    *io = (ctl_bulk_io_t){ o_read, o_write, o };
    *obj = o;
    memcpy(o->data, T.kept, T.have * CHUNK);
    *have = T.have;
    return CTL_OK;
}

static void t_end(void *arg, void *obj, ctl_bulk_result_t result, uint64_t resume) {
    obj_t *const o = obj;
    CHECK(arg == &T && T.open > 0 && result != CTL_BULK_RUNNING);
    T.ended++;
    T.open--;
    T.result = result;
    T.resume = resume;
    if (o->len <= sizeof(T.last)) memcpy(T.last, o->data, o->len);
    free(o->data);
    free(o);
}

static const ctrl_bulk_type_t BOTH = { .type = TYPE, .right_get = R_GET, .right_put = R_PUT, .total_max = 30 * CHUNK, .get_open = t_get, .put_open = t_put, .end = t_end, .arg = &T },
                              NEITHER = { .type = 7, .end = t_end, .arg = &T };

static void cb_bulk(void *arg, ctl_session_t *s, ctl_now_t now) {
    (void)arg;
    ctrl_bulk_serve(&G, s, W.r->peer[s->peer].name, g_rights, now);
}
static void cb_end(void *arg, ctl_session_t *s) {
    (void)arg;
    ctrl_bulk_session_end(&G, s);
}

static void begin(void) {
    memset(&G, 0, sizeof(G));
    memset(&T, 0, sizeof(T));
    G.c = W.c;
    CHECK(ctrl_bulk_register(&G, &BOTH) && ctrl_bulk_register(&G, &NEITHER));
    g_rights = R_GET | R_PUT;
    W_CB.bulk = cb_bulk;
    W_CB.session_end = cb_end;
    w_begin();
}
static void end(void) {
    w_end();
    CHECK(G.n == 0 && T.open == 0 && T.opened == T.ended);
}

/* ---- the clients' side ---- */
typedef struct { ctl_bulk_t b; bool used; uint8_t data[40 * CHUNK]; } side_t;
static side_t S[6];

static int c_read(void *arg, uint64_t off, uint8_t *p, size_t n) { memcpy(p, ((side_t *)arg)->data + off, n); return CTL_OK; }
static int c_write(void *arg, uint64_t off, const uint8_t *p, size_t n) { memcpy(((side_t *)arg)->data + off, p, n); return CTL_OK; }

static void c_free(int i) {
    if (S[i].used) ctl_bulk_free(&S[i].b);
    S[i].used = false;
}
static void c_free_all(void) { for (int i = 0; i < 6; i++) c_free(i); }

static ctl_bulk_desc_t desc(uint8_t what, uint16_t type) {
    ctl_bulk_desc_t d = { .object_type = type, .chunk_size = CHUNK };
    d.object_id[0] = what;
    return d;
}
static void c_get(int i, w_client_t *k, const ctl_bulk_desc_t *d) {
    const ctl_bulk_io_t io = { c_read, c_write, &S[i] };
    c_free(i);
    CHECK(ctl_bulk_get(&S[i].b, W.c, &k->s.conn, W.now.mono, d, NULL, sizeof(S[i].data), &io) == CTL_OK);
    S[i].used = true;
}
static void c_put(int i, w_client_t *k, ctl_bulk_desc_t d, unsigned chunks) {
    const ctl_bulk_io_t io = { c_read, c_write, &S[i] };
    c_free(i);
    for (size_t n = 0; n < sizeof(S[i].data); n++) S[i].data[n] = (uint8_t)(n / 97 + n);
    d.total_len = (uint64_t)chunks * CHUNK;
    CHECK(ctl_bulk_describe(W.c, &io, &d) == CTL_OK);
    CHECK(ctl_bulk_put(&S[i].b, W.c, &k->s.conn, W.now.mono, &d, &io) == CTL_OK);
    S[i].used = true;
}
static void run(uint64_t us) {
    for (uint64_t t = 0; t < us; t += 5 * CTL_MSEC) {
        for (int i = 0; i < 6; i++) if (S[i].used) (void)ctl_bulk_pump(&S[i].b, W.now.mono);
        w_run(5 * CTL_MSEC);
    }
}

/* === tests === */

static void registry(void) {
    static ctrl_bulk_reg_t g;
    ctrl_bulk_type_t t[CTRL_BULK_TYPES + 1];
    for (int i = 0; i <= CTRL_BULK_TYPES; i++) {
        t[i] = (ctrl_bulk_type_t){ .type = (uint16_t)(i + 1) };
        CHECK(ctrl_bulk_register(&g, &t[i]) == (i < CTRL_BULK_TYPES) && (i == 0 || !ctrl_bulk_register(&g, &t[0])));
    }
}

static void transfers(void) {
    begin();
    w_client_t *const a = w_peer(0, "web1", CTL_R_READ), *const b = w_peer(1, "web2", CTL_R_READ);
    CHECK(w_handshake(a) && w_handshake(b));
    ctl_bulk_desc_t d = desc(20, TYPE);
    c_get(0, a, &d);
    run(3 * CTL_SEC);
    CHECK(S[0].b.result == CTL_BULK_COMPLETE && T.opened == 1 && T.ended == 1 && T.result == CTL_BULK_COMPLETE && G.n == 0 && strcmp(T.peer, "web1") == 0 && memcmp(S[0].data, T.last, 20 * CHUNK) == 0);
    c_put(1, b, desc(1, TYPE), 30);
    run(3 * CTL_SEC);
    CHECK(S[1].b.result == CTL_BULK_COMPLETE && T.ended == 2 && T.result == CTL_BULK_COMPLETE && strcmp(T.peer, "web2") == 0 && memcmp(S[1].data, T.last, 30 * CHUNK) == 0);
    /* two at once in each session, in both directions; RPC goes on beside them */
    c_get(0, a, &d);
    c_put(1, a, desc(2, TYPE), 25);
    c_put(2, b, desc(3, TYPE), 11);
    d = desc(9, TYPE);
    c_get(3, b, &d);
    run(20 * CTL_MSEC);
    CHECK(G.n >= 2);
    CHECK(w_call(a, CTL_OP_STATUS, NULL, 0) == CTL_ST_OK);
    run(5 * CTL_SEC);
    for (int i = 0; i < 4; i++) CHECK(S[i].b.result == CTL_BULK_COMPLETE);
    CHECK(T.opened == 6 && T.ended == 6 && G.n == 0);
    /* an object that says AGAIN: the transfer waits, and goes on */
    T.again = true;
    c_get(0, a, &d);
    c_put(1, a, desc(2, TYPE), 5);
    run(10 * CTL_SEC);
    CHECK(G.n == 2 && S[0].b.result == CTL_BULK_RUNNING && S[1].b.result == CTL_BULK_RUNNING);
    T.again = false;
    run(3 * CTL_SEC);
    CHECK(G.n == 0 && S[0].b.result == CTL_BULK_COMPLETE && S[1].b.result == CTL_BULK_COMPLETE);
    /* ... or it ends, and is taken up again */
    memcpy(T.kept, S[1].data, sizeof(T.kept));
    c_put(1, a, desc(2, TYPE), 12);
    while (!(G.n == 1 && G.x[0]->b.next >= 4)) run(5 * CTL_MSEC);
    T.again = true;
    run(25 * CTL_SEC);
    CHECK(G.n == 0 && T.result == CTL_BULK_ABORTED && T.resume >= 4 && T.resume < 12 && S[1].b.result == CTL_BULK_ABORTED && S[1].b.status == CTL_ST_BUSY);
    T.again = false;
    T.have = T.resume;
    c_put(1, a, desc(2, TYPE), 12);
    run(3 * CTL_SEC);
    CHECK(T.result == CTL_BULK_COMPLETE && S[1].b.d.start_chunk == T.have && memcmp(S[1].data, T.last, 12 * CHUNK) == 0);
    c_free_all();
    end();
}

/* The way out has no room: nothing is made, so nothing counts as lost, and it goes on when there is room again */
static bool g_room;
static unsigned g_asked;
static bool cb_room(void *arg) { (void)arg; g_asked += !g_room; return g_room; }
static void no_room(void) {
    W_CB.may_send = cb_room;
    g_room = true;
    begin();
    w_client_t *const a = w_peer(0, "web1", CTL_R_READ);
    CHECK(w_handshake(a));
    const ctl_session_t *s = NULL;
    for (int i = 0; i < CTL_SESSIONS; i++) if (W.r->sess.s[i]) s = W.r->sess.s[i];
    CHECK(s);
    const ctl_bulk_desc_t d = desc(20, TYPE);
    c_get(0, a, &d);
    run(10 * CTL_MSEC);
    CHECK(S[0].b.result == CTL_BULK_RUNNING);
    for (int i = 0; i < 40 && S[0].b.result == CTL_BULK_RUNNING; i++) {
        g_room = false;
        g_asked = 0;
        const uint64_t sent = s->conn.next_pn;
        run(10 * CTL_MSEC);
        CHECK(s->conn.next_pn == sent && g_asked);
        g_room = true;
        run(5 * CTL_MSEC);
        CHECK(s->conn.next_pn > sent);
    }
    run(3 * CTL_SEC);
    CHECK(S[0].b.result == CTL_BULK_COMPLETE && memcmp(S[0].data, T.last, 20 * CHUNK) == 0 && s->conn.cc.congestion_events == 0);
    c_free_all();
    end();
    W_CB.may_send = NULL;
}

static void refusals(void) {
    begin();
    w_client_t *const a = w_peer(0, "web1", CTL_R_READ);
    CHECK(w_handshake(a));
    static const struct { uint8_t id0, id1; uint16_t type; uint64_t start; uint32_t rights; uint16_t status; unsigned opened; } GET[] = {
        { 3, 0, 9, 0, R_GET, CTL_ST_NOT_FOUND, 0 }, { 3, 0, 7, 0, R_GET, CTL_ST_NOT_FOUND, 0 }, { 3, 0, TYPE, 0, R_PUT, CTL_ST_DENIED, 0 }, { 0xff, 0, TYPE, 0, R_GET, CTL_ST_NOT_FOUND, 0 },
        { 0xfe, 0, TYPE, 0, R_GET, CTL_ST_BUSY, 0 }, { 0xfd, 0, TYPE, 0, R_GET, CTL_ST_FAILED, 0 }, { 3, 1, TYPE, 0, R_GET, CTL_ST_TOO_LARGE, 1 }, { 3, 0, TYPE, 4, R_GET, CTL_ST_BAD_REQUEST, 1 },
    };
    for (size_t i = 0; i < sizeof(GET) / sizeof(GET[0]); i++) {
        ctl_bulk_desc_t d = desc(GET[i].id0, GET[i].type);
        d.object_id[1] = GET[i].id1;
        d.start_chunk = GET[i].start;
        g_rights = GET[i].rights;
        T.opened = T.ended = 0;
        c_get(0, a, &d);
        run(300 * CTL_MSEC);
        CHECK(S[0].b.result == CTL_BULK_ABORTED && S[0].b.status == GET[i].status && G.n == 0 && T.opened == GET[i].opened && T.ended == T.opened && T.reads == 0);
    }
    static const struct { uint8_t id0; uint16_t type; unsigned chunks; uint32_t rights; uint16_t status; } PUT[] = {
        { 1, 9, 3, R_PUT, CTL_ST_NOT_FOUND }, { 1, 7, 3, R_PUT, CTL_ST_NOT_FOUND }, { 1, TYPE, 3, R_GET, CTL_ST_DENIED }, { 1, TYPE, 31, R_PUT, CTL_ST_TOO_LARGE }, { 0xfe, TYPE, 3, R_PUT, CTL_ST_BUSY },
    };
    for (size_t i = 0; i < sizeof(PUT) / sizeof(PUT[0]); i++) {
        g_rights = PUT[i].rights;
        T.opened = 0;
        T.ended = 0;
        c_put(0, a, desc(PUT[i].id0, PUT[i].type), PUT[i].chunks);
        run(300 * CTL_MSEC);
        CHECK(S[0].b.result == CTL_BULK_ABORTED && S[0].b.status == PUT[i].status && S[0].b.accept_chunk == 0 && T.opened == 0 && G.n == 0);
    }
    /* what is no first message, and one that does not come */
    ctl_stream_t *st = ctl_stream_open(&a->s.conn, W.now.mono, true);
    CHECK(st && ctl_stream_reserve(&a->s.conn, st, 4096) == CTL_OK && ctl_stream_write(&a->s.conn, st, W.now.mono, (const uint8_t *)"nonsense nonsense", 17, false) == CTL_OK);
    run(100 * CTL_MSEC);
    CHECK(st->rx_reset && st->rx_code == CTL_ST_BAD_REQUEST && G.n == 0);
    ctl_stream_stop(&a->s.conn, st, 0);
    ctl_stream_reset(&a->s.conn, st, 0);
    ctl_stream_sweep(&a->s.conn, st);
    run(100 * CTL_MSEC);
    /* a third one in the same session: BUSY, and the two go on */
    g_rights = R_GET | R_PUT;
    T.opened = T.ended = 0;
    T.again = true;
    const ctl_bulk_desc_t d = desc(5, TYPE);
    c_get(0, a, &d);
    c_put(1, a, desc(1, TYPE), 4);
    run(100 * CTL_MSEC);
    CHECK(G.n == 2);
    st = ctl_stream_open(&a->s.conn, W.now.mono, true);
    if (!st) {                                   /* (the client's own limit; the server is asked all the same) */
        a->s.conn.theirs.max_bulk_streams = 4;
        st = ctl_stream_open(&a->s.conn, W.now.mono, true);
    }
    uint8_t m[200];
    CHECK(st && ctl_stream_reserve(&a->s.conn, st, 4096) == CTL_OK && ctl_stream_write(&a->s.conn, st, W.now.mono, m, ctl_bulk_put_desc(m, CTL_B_GET, &d), false) == CTL_OK);
    run(100 * CTL_MSEC);
    CHECK(st->rx_reset && st->rx_code == CTL_ST_BUSY && G.n == 2 && T.opened == 2);
    ctl_stream_stop(&a->s.conn, st, 0);
    ctl_stream_reset(&a->s.conn, st, 0);
    ctl_stream_sweep(&a->s.conn, st);
    T.again = false;
    run(2 * CTL_SEC);
    CHECK(S[0].b.result == CTL_BULK_COMPLETE && S[1].b.result == CTL_BULK_COMPLETE && G.n == 0);
    c_free_all();
    end();
}

/* Every way in which a session ends, with a transfer in each direction under way in it and one in the session of another peer, which goes on */
static void session_ends(void) {
    enum { REVOKED = 0, REMOVED, CEILING, CLOSED, AGE, REPLACED, CLOCK, ALL, WAYS };
    for (int way = 0; way < WAYS; way++) for (int dry = 0; dry < 2; dry++) {
        begin();
        w_client_t *const a = w_peer(0, "web1", CTL_R_READ | CTL_R_NOTIFY), *const b = w_peer(1, "web2", CTL_R_READ);
        CHECK(w_handshake(a) && w_handshake(b));
        ctl_bulk_desc_t d = desc(30, TYPE);
        c_get(2, b, &d);
        while (G.n == 0) run(5 * CTL_MSEC);      /* (the first one in the table) */
        c_get(0, a, &d);
        c_put(1, a, desc(1, TYPE), 30);
        for (int i = 0; i < 1000 && !(G.n == 3 && S[0].b.next > 2 && S[1].b.next > 2); i++) run(5 * CTL_MSEC);
        CHECK(G.n == 3 && T.opened == 3);
        T.again = dry;
        if (dry) run(100 * CTL_MSEC);            /* (a chunk is held, a hash is begun) */
        CHECK(G.n == 3);
        const ctl_session_t *old = NULL;
        for (int i = 0; i < CTL_SESSIONS; i++) if (W.r->sess.s[i] && W.r->sess.s[i]->peer == 0) old = W.r->sess.s[i];
        const unsigned sessions = ctl_sesstab_count(&W.r->sess, -1, 0);
        switch (way) {
            case REVOKED: CHECK(ctl_resp_revoke(W.r, "web1") == CTL_OK); break;
            case REMOVED: CHECK(ctl_resp_remove(W.r, "web1") == CTL_OK); break;
            case CEILING: CHECK(ctl_resp_policy(W.r, W.now, CTL_R_READ) == 1); break;
            case CLOSED:
                ctl_conn_close(&a->s.conn, CTL_CLOSE_DONE);
                w_clients_flush();
                while (w_deliver()) {}
                break;
            case AGE:                            /* (one that is idle ends later than its transfers, which have 30 s) */
                for (int i = 0; i < CTL_SESSIONS; i++) if (W.r->sess.s[i] && W.r->sess.s[i]->peer == 0) W.r->sess.s[i]->die_at = W.now.mono;
                ctl_resp_tick(W.r, W.now);
                break;
            case REPLACED:                       /* by the fifth one of the same peer */
                c_free(0);
                c_free(1);
                for (int i = 0; i < 4; i++) {
                    w_run(1100 * CTL_MSEC);
                    ctl_session_free(&a->s);     /* (the server is not told) */
                    a->up = false;
                    ctl_init_free(&a->in);
                    CHECK(ctl_init_connect(&a->in, W.c, &a->key, W.r->server[0].pk, W.disk.peer[0].locator[0]) == CTL_OK);
                    w_wire(a);
                    for (int j = 0; j < CTL_SESSIONS; j++) if (W.r->sess.s[j] == old) W.r->sess.s[j]->last_used = 0;      /* (its repeated packets count as use) */
                    CHECK(w_handshake(a));
                }
                break;
            case CLOCK:
                W.now.wall += 6 * CTL_SEC;
                ctl_resp_tick(W.r, W.now);
                break;
            default: w_stop(); break;
        }
        const unsigned left = way == CLOCK || way == ALL ? 0 : 1;
        if (!(G.n == left && T.opened == 3 && T.open == left)) fprintf(stderr, "way %d dry %d: %u transfers, %u opened, %u open\n", way, dry, G.n, T.opened, T.open);
        CHECK(G.n == left && T.opened == 3 && T.open == left);
        if (left) CHECK(G.x[0]->s->peer == 1);
        if (way != ALL && way != REPLACED) CHECK(ctl_sesstab_count(&W.r->sess, -1, 0) < sessions);
        T.again = false;
        if (W.r) run(4 * CTL_SEC);               /* whatever comes from the old session finds nothing */
        if (left) CHECK(S[2].b.result == CTL_BULK_COMPLETE && T.result == CTL_BULK_COMPLETE);
        CHECK(G.n == 0 && T.ended == 3);
        c_free_all();
        end();
    }
}

/* the session ends while an object comes: what has come can be kept, and the next session goes on there */
static void resume(void) {
    begin();
    w_client_t *const a = w_peer(0, "web1", CTL_R_READ);
    CHECK(w_handshake(a));
    c_put(0, a, desc(1, TYPE), 25);
    while (!(G.n == 1 && G.x[0]->b.next >= 6)) run(5 * CTL_MSEC);
    CHECK(ctl_sesstab_drop_all(&W.r->sess, -1, -1, NULL) == 1 && G.n == 0 && T.result == CTL_BULK_ABORTED && T.resume >= 6 && T.resume < 25);
    T.have = T.resume;
    memcpy(T.kept, T.last, sizeof(T.kept));
    memset(T.last, 0, sizeof(T.last));
    c_free_all();
    W.qn = 0;
    w_advance(1100 * CTL_MSEC);
    ctl_init_free(&a->in);
    CHECK(ctl_init_connect(&a->in, W.c, &a->key, W.r->server[0].pk, W.disk.peer[0].locator[0]) == CTL_OK);
    w_wire(a);
    CHECK(w_handshake(a));
    c_put(0, a, desc(1, TYPE), 25);
    run(3 * CTL_SEC);
    CHECK(S[0].b.result == CTL_BULK_COMPLETE && S[0].b.d.start_chunk == T.have && T.result == CTL_BULK_COMPLETE && memcmp(S[0].data, T.last, 25 * CHUNK) == 0);
    c_free_all();
    /* a session that ends while the peer fetches: nothing is to be kept here */
    const ctl_bulk_desc_t d = desc(30, TYPE);
    c_get(0, a, &d);
    while (!(G.n == 1 && G.x[0]->b.next >= 3)) run(5 * CTL_MSEC);
    CHECK(ctl_sesstab_drop_all(&W.r->sess, -1, -1, NULL) == 1 && T.result == CTL_BULK_ABORTED && T.resume == 0);
    c_free_all();
    end();
}

int main(void) {
    printf("test_ctrl_bulk\n");
    t_fake_pq = true;
    CHECK(ctl_crypto_new(&W.c) != CTL_ERR);
    RUN(registry);
    RUN(transfers);
    RUN(no_room);
    RUN(refusals);
    RUN(session_ends);
    RUN(resume);
    ctl_crypto_free(W.c);
    printf("OK\n");
    return 0;
}
