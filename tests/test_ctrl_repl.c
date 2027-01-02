/*
 * test_ctrl_repl.c - the feeds of `karidns-ctrl serve` (src/ctrld/ctrl_repl.c): the test is the server at the other end of the pipes, and the peers.  Calls and transfers are made by hand:
 * what a peer gets is what ctl_rpc_finish() is given, and an object is read through the functions that a transfer uses.  The disk can be full, and memory can be missing.
 */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/param.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#include "ctl_test.h"

static int t_no_memory, t_no_write, t_no_open;   /* the n-th call from now fails (0: none) */
static int64_t t_bavail = -1, t_ffree = -1;      /* what fstatfs() says; -1: the truth */
static bool t_is(int *n) { return *n > 0 && --*n == 0; }
static void *t_malloc(size_t n) { return t_is(&t_no_memory) ? NULL : malloc(n); }
static void *t_calloc(size_t k, size_t n) { return t_is(&t_no_memory) ? NULL : calloc(k, n); }
static void *t_realloc(void *p, size_t n) { return t_is(&t_no_memory) ? NULL : realloc(p, n); }
static ssize_t t_write(int fd, const void *p, size_t n) {
    if (t_is(&t_no_write)) return errno = ENOSPC, -1;
    return write(fd, p, n);
}
static int t_statfs(int fd, struct statfs *s) {
    const int r = fstatfs(fd, s);
    if (t_bavail >= 0) s->f_bavail = t_bavail == 1 ? -100 : t_bavail;      /* (1: root has used the reserve) */
    if (t_ffree >= 0) s->f_ffree = t_ffree;
    return r;
}
/* There is one clock, that of the test.  With that of the host beside it, what the peers fetch is held until so long after the start of the host: for ever on one that runs for days, and not at all on one that
 * was started a moment ago */
static uint64_t g_mono;
static int t_gettime(clockid_t id, struct timespec *t) {
    (void)id;
    *t = (struct timespec){ (time_t)(g_mono / 1000000), (long)(g_mono % 1000000 * 1000) };
    return 0;
}
static unsigned g_opens;                         /* files that were opened */
static int t_openat(int dir, const char *path, int flags, ...) {
    g_opens++;
    if (t_is(&t_no_open)) return errno = EMFILE, -1;
    return openat(dir, path, flags, 0600);
}

#define REPL_SPOOL_MAX 3000000ull
#define AGES_ROOM 600000u
#define AGES_SLICE 50
#include "../src/ctrld/ctrl_repl.h"
#include "../src/ctrld/ctrl_state.h"
static void t_finish(ctl_rpc_t *r, ctl_call_t *call, uint64_t mono, uint16_t status, const uint8_t *tlv, size_t len);
#define malloc t_malloc
#define calloc t_calloc
#define realloc t_realloc
#define write t_write
#define fstatfs t_statfs
#define openat t_openat
#define ctl_rpc_finish t_finish
#define clock_gettime t_gettime
#include "../src/ctrld/ctrl_repl.c"
#include "../src/ctrld/ctrl_feed.c"
#include "../src/ctrld/ctrl_ages.c"
#undef malloc
#undef calloc
#undef realloc
#undef write
#undef fstatfs
#undef openat
#undef ctl_rpc_finish
#undef clock_gettime

/* --- the peers ------------------------------------------------------------------------------------------------------------------------------------------------ */
static ctl_crypto_t *C;
static ctl_resp_t *P;                            /* peers p0, p1, ... */
static ctrl_repl_t *R;
static ctrl_bulk_reg_t G;
static int g_dir;
static struct { bool done; uint16_t status; uint8_t *tlv; size_t len; } A[CTL_CALLS];      /* the answers */

static void t_finish(ctl_rpc_t *r, ctl_call_t *k, uint64_t mono, uint16_t status, const uint8_t *tlv, size_t len) {
    const long i = k - r->call;
    (void)mono;
    CHECK(k->running && !A[i].done);
    k->running = k->used = false;
    A[i].done = true;
    A[i].status = status;
    A[i].tlv = realloc(A[i].tlv, len + 1);
    A[i].len = len;
    if (len) memcpy(A[i].tlv, tlv, len);
    CHECK(ctl_tlv_check(A[i].tlv, len) == CTL_OK && len <= ctl_op_find(k->op->op)->resp_max - CTL_ENV_LEN);
}

static uint8_t g_req[CTL_RPC_REQ_MAX];
static size_t g_len;
static void req(const char *feed) {
    g_len = 0;
    if (feed) CHECK(ctl_tlv_put(g_req, sizeof(g_req), &g_len, CTL_T_FEED, feed, strlen(feed)) == CTL_OK);
}
static void with(uint16_t tag, const void *p, size_t n) { CHECK(ctl_tlv_put(g_req, sizeof(g_req), &g_len, tag, p, n) == CTL_OK); }

/* the request goes in as call i */
static void call(unsigned i, unsigned peer, uint16_t op) {
    static ctl_session_t s;
    ctl_call_t *const k = &P->rpc.call[i];
    CHECK(!k->running && ctl_tlv_check(g_req, g_len) == CTL_OK);
    *k = (ctl_call_t){ .used = true, .running = true, .peer = peer, .s = &s, .op = ctl_op_find(op) };
    A[i].done = false;
    uint8_t *const p = malloc(g_len + 1);        /* (it is gone when the call returns) */
    memcpy(p, g_req, g_len);
    ctrl_repl_exec(R, k, (ctl_now_t){ g_mono, 0 }, p, g_len);
    memset(p, 0xee, g_len);
    free(p);
}
static uint16_t status_at(unsigned i, int line) {
    if (!A[i].done) printf("call %u has no answer, line %d\n", i, line);
    CHECK(A[i].done);
    return A[i].status;
}
#define status(i) status_at(i, __LINE__)
static const uint8_t *got(unsigned i, uint16_t tag, size_t *n) {
    ctl_tlv_t t;
    if (!ctl_tlv_find(A[i].tlv, A[i].len, tag, &t)) return NULL;
    if (n) *n = t.len;
    return t.val;
}

/* --- the server ------------------------------------------------------------------------------------------------------------------------------------------------- */
static int g_to, g_from;                         /* the ends of the server */
static ctl_kcr_t W;                              /* the last frame of karidns-ctrl */
static uint8_t g_w[CTL_KCR_WANT_MAX];

static void look(unsigned peer);
static void say_age(unsigned no, uint32_t age);
static struct { bool there, aged; uint32_t age; uint64_t times; } H;
static void turn(void) {
    for (int i = 0; i < 4000; i++) {
        ctrl_repl_read(R);
        if (ctrl_repl_turn(R, (ctl_now_t){ g_mono, 0 }) != g_mono) return;
    }
    CHECK(!"it comes to an end");
}
static bool g_stands;                            /* the process gets no CPU: what is written to it waits */
static void raw(const uint8_t *b, size_t n) {
    struct pollfd p = { .fd = R->in, .events = POLLIN };
    if (!g_stands && R->ilen == 0 && poll(&p, 1, 0) == 0) R->empty = g_mono;
    while (n) {
        const ssize_t k = write(g_to, b, n);
        if (k < 0) {
            CHECK(errno == EAGAIN);
            ctrl_repl_read(R);
            (void)ctrl_repl_turn(R, (ctl_now_t){ g_mono, 0 });
            const char *why;
            if (ctrl_repl_over(R, &why)) return;
            continue;
        }
        b += k;
        n -= (size_t)k;
    }
}
/* what karidns-ctrl asks: its type, or 0 */
static int asked(void) {
    turn();
    uint8_t h[CTL_KCR_HDR];
    if (read(g_from, h, sizeof(h)) != (ssize_t)sizeof(h)) return 0;
    memcpy(g_w, h, sizeof(h));
    const size_t n = ctl_get32(h + 8);
    CHECK(n <= sizeof(g_w) - sizeof(h) && read(g_from, g_w + sizeof(h), n) == (ssize_t)n && ctl_kcr_next(g_w, sizeof(h) + n, CTL_KCR_DAEMON, h[4] == CTL_KCR_HELLO, &W) > 0);
    return W.type;
}

typedef struct { uint8_t w[64]; uint16_t n; } nm_t;
static nm_t nm(unsigned i) {
    nm_t x;
    const int l = snprintf((char *)x.w + 1, 60, "z%04u", i);
    x.w[0] = (uint8_t)l;
    memcpy(x.w + 1 + l, "\4test", 6);
    x.n = (uint16_t)(l + 7);
    return x;
}
static uint64_t g_def = 1;                       /* the definition of the feeds that are said */
static void feed(unsigned no, const char *name, unsigned from, unsigned npeers) {
    static uint8_t b[CTL_KCR_MAX];
    char p[8][8], *v[8];
    for (unsigned i = 0; i < npeers; i++) snprintf(v[i] = p[i], 8, "p%u", from + i);
    raw(b, ctl_kcr_put_feed(b, (uint16_t)no, g_def, name, v, npeers));
}
static void feeds(unsigned n) {
    uint8_t b[32];
    raw(b, ctl_kcr_put_feeds(b, (uint16_t)n));
}
static void id_of(unsigned zone, unsigned version, uint8_t id[48]) {
    memset(id, 0, 48);
    ctl_put32(id, zone + 1);
    ctl_put32(id + 4, version);
}
static void zone(unsigned no, unsigned i, unsigned version, uint64_t size) {
    uint8_t b[CTL_KCR_WANT_MAX], id[48];
    const nm_t x = nm(i);
    id_of(i, version, id);
    raw(b, ctl_kcr_put_zone(b, (uint16_t)no, x.w, x.n, version, size, version ? id : NULL));
}
static void gone(unsigned no, unsigned i) {
    uint8_t b[CTL_KCR_WANT_MAX];
    const nm_t x = nm(i);
    raw(b, ctl_kcr_put_gone(b, (uint16_t)no, x.w, x.n));
}
static void complete(unsigned no) {
    uint8_t b[32];
    raw(b, ctl_kcr_put_complete(b, (uint16_t)no));
    turn();
}
static uint32_t g_begin;                         /* how old the next zones are */
static void begin(void) {
    uint8_t b[32];
    raw(b, ctl_kcr_put_begin(b, W.token, CTL_KCR_WHOLE, g_begin));
}
/* n octets of the content of a zone: they can be packed, but not to nothing */
static void data(unsigned seed, size_t n) {
    static uint8_t b[CTL_KCR_MAX];
    uint64_t x = seed + 1;
    while (n) {
        const size_t k = n < CTL_KCR_DATA_MAX ? n : CTL_KCR_DATA_MAX;
        for (size_t i = 0; i < k; i++) b[CTL_KCR_HDR + 8 + i] = (uint8_t)((x = x * 6364136223846793005ull + 1442695040888963407ull) >> 60);
        (void)ctl_kcr_put_data(b, W.token, k);
        raw(b, CTL_KCR_HDR + 8 + k);
        n -= k;
    }
}
static void end(uint8_t state, unsigned i, unsigned version, uint64_t size) {
    uint8_t b[100], id[48];
    id_of(i, version, id);
    raw(b, ctl_kcr_put_end(b, W.token, state, size, id));
}
static void serve(unsigned i, unsigned version, size_t size) {
    begin();
    data(i, size);
    end(CTL_KCR_OK, i, version, size);
}

static void open_repl(void) {
    int a[2], b[2];
    CHECK(pipe2(a, O_NONBLOCK) == 0 && pipe2(b, O_NONBLOCK) == 0);
    memset(&G, 0, sizeof(G));
    G.c = C;
    R = ctrl_repl_open(C, g_dir, a[0], b[1], &G);
    g_to = a[1];
    g_from = b[0];
    if (!R) return;
    CHECK(G.ntypes == 3);
    ctrl_repl_attach(R, P);
}
static void start(void) {
    uint8_t b[32];
    g_mono += 100 * CTL_SEC;
    open_repl();
    CHECK(R && asked() == CTL_KCR_HELLO && W.version == CTL_KCR_VERSION);
    raw(b, ctl_kcr_put_hello(b));
}
static void stop(void) {
    memset(P->rpc.call, 0, sizeof(P->rpc.call));
    close(R->in);
    close(R->out);
    close(g_to);
    close(g_from);
    ctrl_repl_free(R);
    R = NULL;
}
static unsigned files(void) {
    const int d = openat(g_dir, "spool", O_RDONLY | O_DIRECTORY);
    char *const l = st_list(d);
    unsigned n = 0;
    for (const char *p = l; *p; p += strlen(p) + 1) n++;
    free(l);
    close(d);
    return n;
}

/* --- objects ---------------------------------------------------------------------------------------------------------------------------------------------------------- */
typedef struct { const ctrl_bulk_type_t *t; ctl_bulk_desc_t d; ctl_bulk_io_t io; void *o; } obj_t;
static int fetch(obj_t *x, unsigned peer, uint16_t type, const uint8_t id[48], uint32_t chunk) {
    char name[8];
    snprintf(name, sizeof(name), "p%u", peer);
    memset(x, 0, sizeof(*x));
    for (unsigned i = 0; i < G.ntypes; i++) if (G.type[i]->type == type) x->t = G.type[i];
    CHECK(x->t && x->t->right_get == CTL_R_BULK_GET && !x->t->put_open);
    x->d.chunk_size = chunk;
    return x->t->get_open(x->t->arg, name, id, &x->d, &x->io, &x->o);
}
static void fetch_end(obj_t *x) { x->t->end(x->t->arg, x->o, CTL_BULK_COMPLETE, 0); }

/* The content of an object; its hashes are those of the description */
static uint8_t *content(unsigned peer, uint16_t type, const uint8_t id[48], size_t *n) {
    obj_t x;
    CHECK(fetch(&x, peer, type, id, 1u << 20) == CTL_OK && x.d.total_len > OBJ_HDR && x.d.chunk_size == CHUNK);
    ctl_bulk_desc_t d = { .chunk_size = CHUNK, .total_len = x.d.total_len };
    CHECK(ctl_bulk_describe(C, &x.io, &d) == CTL_OK && memcmp(d.object_hash, x.d.object_hash, 48) == 0 && memcmp(d.chunk_root, x.d.chunk_root, 48) == 0 && x.d.hash_alg == d.hash_alg);
    uint8_t *const p = malloc(x.d.total_len);
    CHECK(x.io.read(x.io.arg, 0, p, x.d.total_len) == CTL_OK && memcmp(p, "KRO1", 4) == 0 && ctl_get16(p + 4) == type && p[7] == 0);
    uLongf len = 40u << 20;
    uint8_t *const out = malloc(len);
    if (p[6]) CHECK(uncompress(out, &len, p + OBJ_HDR, (uLong)(x.d.total_len - OBJ_HDR)) == Z_OK);
    else memcpy(out, p + OBJ_HDR, len = (uLongf)(x.d.total_len - OBJ_HDR));
    CHECK(type != REPL_OBJ_BATCH || p[6] == 1);
    fetch_end(&x);
    free(p);
    *n = len;
    return out;
}

/* One zone at p: which one, its state, and that its octets are those that were sent */
static size_t batch_zone(const uint8_t *p, size_t len, unsigned *i, uint8_t *state, uint8_t id[48]) {
    size_t at = 1u + p[0] + 6;
    uint64_t size = 0, x;
    CHECK(len > at + 4 && sscanf((const char *)p + 1, "z%4u", i) == 1 && memcmp(p + at, "\0\0\0\0", 4) == 0);
    x = *i + 1;
    for (at += 4;;) {
        CHECK(len - at >= 4);
        const uint32_t k = ctl_get32(p + at);
        at += 4;
        if (!k) break;
        CHECK(k <= len - at);
        for (uint32_t c = 0; c < k; c++) CHECK(p[at + c] == (uint8_t)((x = x * 6364136223846793005ull + 1442695040888963407ull) >> 60));
        at += k;
        size += k;
    }
    CHECK(len - at >= 60 && ctl_is_zero(p + at + 1, 3));
    *state = p[at];
    CHECK(ctl_get64(p + at + 4) == (*state ? 0 : size));
    memcpy(id, p + at + 12, 48);
    return at + 60;
}

/* --- the tests ------------------------------------------------------------------------------------------------------------------------------------------------------------ */

static uint8_t g_plan[CTL_RPC_REQ_MAX];
static size_t g_plan_len;
static void want(unsigned i, unsigned version) {
    const nm_t x = nm(i);
    memcpy(g_plan + g_plan_len, x.w, x.n);
    id_of(i, version, g_plan + g_plan_len + x.n);
    memset(g_plan + g_plan_len + x.n + 48, 0, 48);
    g_plan_len += x.n + 96u;
}
static void plan_call(unsigned c, unsigned peer, const char *f) {
    req(f);
    with(CTL_T_ZONES, g_plan, g_plan_len);
    call(c, peer, CTL_OP_REPL_PLAN);
}
static void plan_of(unsigned c, unsigned peer, const char *f, unsigned i, unsigned version) {
    g_plan_len = 0;
    want(i, version);
    plan_call(c, peer, f);
}

/* has the manifest the zone? */
static bool there(unsigned no, unsigned i) {
    krm_entry_t e;
    const nm_t x = nm(i);
    return feed_find(&R->feed[no], x.w, x.n, &e) == 1 && e.state == KRM_PRESENT;
}

/* two feeds with 20 zones; p0 has both, p1 the first one, p2 the second one */
static void two_feeds(void) {
    start();
    feed(0, "one", 0, 2);
    feed(1, "two", 0, 1);
    feeds(2);
    for (unsigned i = 0; i < 20; i++) zone(0, i, 1, 1000 + i), zone(1, i, 1, 1000 + i);
    complete(0);
    complete(1);
}

static void heads(void) {
    uint8_t id[48];
    start();
    req(NULL);
    call(0, 0, CTL_OP_REPL_HEAD);
    CHECK(status(0) == CTL_ST_BAD_REQUEST);
    req("one");
    call(0, 0, CTL_OP_REPL_HEAD);
    CHECK(status(0) == CTL_ST_NOT_FOUND);
    feed(0, "one", 0, 2);
    feeds(1);
    zone(0, 1, 1, 10);
    turn();
    call(0, 0, CTL_OP_REPL_HEAD);                /* no whole set yet */
    CHECK(status(0) == CTL_ST_OK && A[0].len == 0);
    req("one");
    call(0, 0, CTL_OP_REPL_CHANGES);
    CHECK(status(0) == CTL_ST_BAD_REQUEST);
    memset(id, 9, sizeof(id));
    with(CTL_T_MANIFEST, id, 48);
    call(0, 0, CTL_OP_REPL_CHANGES);
    CHECK(status(0) == CTL_ST_PRECONDITION);
    /* one waits, also for the first set, and a second one of the same peer takes its place */
    uint8_t ms[4];
    ctl_put32(ms, 99999999);
    req("one");
    with(CTL_T_WAIT, ms, 4);
    call(0, 0, CTL_OP_REPL_HEAD);
    call(1, 1, CTL_OP_REPL_HEAD);
    CHECK(!A[0].done && !A[1].done);
    call(2, 0, CTL_OP_REPL_HEAD);
    CHECK(status(0) == CTL_ST_OK && A[0].len == 0 && !A[1].done && !A[2].done);
    CHECK(ctrl_repl_turn(R, (ctl_now_t){ g_mono, 0 }) == g_mono + 60 * CTL_SEC);
    complete(0);
    CHECK(status(1) == CTL_ST_OK && status(2) == CTL_ST_OK && got(1, CTL_T_MANIFEST, NULL) && memcmp(got(1, CTL_T_MANIFEST, NULL), R->feed[0].id, 48) == 0);
    memcpy(id, R->feed[0].id, 48);
    /* what the peer has: it waits until its time is over; another one: at once */
    ctl_put32(ms, 5000);
    req("one");
    with(CTL_T_MANIFEST, id, 48);
    with(CTL_T_WAIT, ms, 4);
    call(0, 0, CTL_OP_REPL_HEAD);
    complete(0);                                 /* (the same set: no news) */
    CHECK(!A[0].done);
    g_mono += 5 * CTL_SEC;
    turn();
    CHECK(status(0) == CTL_ST_OK && memcmp(got(0, CTL_T_MANIFEST, NULL), id, 48) == 0);
    /* nobody waits any more: the session has ended, or the deadline is over; the peer loses the feed; the feed goes */
    call(0, 0, CTL_OP_REPL_HEAD);
    P->rpc.call[0].s = NULL;
    call(1, 1, CTL_OP_REPL_HEAD);
    P->rpc.call[1].answered = true;
    turn();
    CHECK(status(0) == CTL_ST_TIMEOUT && status(1) == CTL_ST_TIMEOUT);
    call(0, 0, CTL_OP_REPL_HEAD);
    call(1, 1, CTL_OP_REPL_HEAD);
    feed(0, "one", 1, 1);
    feeds(1);
    turn();
    CHECK(status(0) == CTL_ST_NOT_FOUND && !A[1].done);
    feeds(0);
    turn();
    CHECK(status(1) == CTL_ST_NOT_FOUND);
    /* six feeds can be waited for */
    for (unsigned i = 0; i < 8; i++) {
        char f[2] = { (char)('a' + i), 0 };
        feed(i, f, 0, 1);
    }
    feeds(8);
    turn();
    for (unsigned i = 0; i < 8; i++) {
        char f[2] = { (char)('a' + i), 0 };
        req(f);
        with(CTL_T_WAIT, ms, 4);
        call(i, 0, CTL_OP_REPL_HEAD);
        CHECK(A[i].done == (i >= 6) && (i < 6 || status(i) == CTL_ST_BUSY));
    }
    stop();
}

static void tables(void) {
    uint8_t id[48];
    krm_root_t root;
    krm_bucket_t b;
    krm_entry_t e;
    const char *why;
    size_t n;
    unsigned zones = 0;
    obj_t x, y, z;
    two_feeds();
    uint8_t *p = content(1, REPL_OBJ_ROOT, R->feed[0].id, &n);
    CHECK(krm_manifest_id(p, n, id) && memcmp(id, R->feed[0].id, 48) == 0 && krm_root_decode(&root, p, n, &why));
    free(p);
    for (unsigned k = 0; k < KRM_BUCKETS; k++) {
        if (!krm_root_has(&root, k)) continue;
        p = content(1, REPL_OBJ_BUCKET, root.id[k], &n);
        CHECK(krm_bucket_id(p, n, id) && memcmp(id, root.id[k], 48) == 0 && krm_bucket_open(&b, k, p, n, &why));
        memcpy(id, root.id[k], 48);
        while (krm_bucket_next(&b, &e)) zones++;
        free(p);
    }
    CHECK(zones == 20);
    /* who may not; what is not there; two at a time */
    CHECK(fetch(&x, 2, REPL_OBJ_ROOT, R->feed[0].id, CHUNK) == CTL_ERR_NOT_FOUND && fetch(&x, 2, REPL_OBJ_BUCKET, id, CHUNK) == CTL_ERR_NOT_FOUND);
    CHECK(fetch(&x, 1, REPL_OBJ_BUCKET, R->feed[0].id, CHUNK) == CTL_ERR_NOT_FOUND && fetch(&x, 1, REPL_OBJ_BATCH, id, CHUNK) == CTL_ERR_NOT_FOUND);
    CHECK(fetch(&x, 1, REPL_OBJ_ROOT, R->feed[0].id, 16384) == CTL_OK && x.d.chunk_size == 16384 && fetch(&y, 1, REPL_OBJ_BUCKET, id, CHUNK) == CTL_OK);
    CHECK(fetch(&z, 1, REPL_OBJ_BUCKET, id, CHUNK) == CTL_ERR_BUSY && fetch(&z, 0, REPL_OBJ_BUCKET, id, CHUNK) == CTL_OK);
    fetch_end(&z);
    /* another manifest: what is being fetched stays as it was.  Another list, in which the peer is still there, and one without it */
    zone(0, 3, 2, 50);
    complete(0);
    uint8_t c[OBJ_HDR];
    CHECK(x.io.read(x.io.arg, 0, c, sizeof(c)) == CTL_OK && fetch(&z, 0, REPL_OBJ_ROOT, id, CHUNK) == CTL_ERR_NOT_FOUND);
    feed(0, "one", 0, 2);
    feeds(1);
    turn();
    CHECK(R->feed[0].have && !R->feed[1].used && x.io.read(x.io.arg, 0, c, sizeof(c)) == CTL_OK);
    feed(0, "one", 0, 1);
    feeds(1);
    turn();
    CHECK(x.io.read(x.io.arg, 0, c, sizeof(c)) == CTL_ERR && y.io.read(y.io.arg, 0, c, sizeof(c)) == CTL_ERR);
    fetch_end(&y);
    fetch_end(&x);
    /* no memory */
    for (int i = 1; i <= 2; i++) {
        t_no_memory = i;
        CHECK(fetch(&x, 0, REPL_OBJ_ROOT, R->feed[0].id, CHUNK) == CTL_ERR_BUSY);
    }
    t_no_memory = 0;
    /* changes */
    memcpy(id, R->feed[0].id, 48);
    gone(0, 4);
    zone(0, 5, 0, 0);
    complete(0);
    req("one");
    with(CTL_T_MANIFEST, id, 48);
    call(0, 0, CTL_OP_REPL_CHANGES);
    CHECK(status(0) == CTL_ST_OK && memcmp(got(0, CTL_T_MANIFEST, NULL), R->feed[0].id, 48) == 0 && got(0, CTL_T_ZONES, &n) && n == 2 * (12u + 1));
    stop();
}

static void batches(void) {
    uint8_t id[48], zid[48], st;
    unsigned i;
    size_t n;
    two_feeds();
    g_plan_len = 0;
    for (i = 2; i < 7; i++) want(i, 1);
    want(30, 1);                                 /* not in the feed */
    plan_call(0, 0, "one");
    /* 2 as wanted, 3 has changed meanwhile, 4 is not there any more, 5 fails in the middle, 6 in more pieces */
    static const unsigned V[] = { 1, 2, 0, 1, 1 };
    for (i = 2; i < 7; i++) {
        CHECK(asked() == CTL_KCR_WANT && W.feed == 0 && W.zone_len == nm(i).n && memcmp(W.zone, nm(i).w, W.zone_len) == 0 && !A[0].done);
        id_of(i, 1, id);
        CHECK(memcmp(W.id, id, 48) == 0);
        g_begin = i == 6 ? CTL_AGE_NONE : 8 + i;
        if (i == 4) {
            end(CTL_KCR_NOT_THERE, 0, 0, 0);
        } else if (i == 5) {
            begin();
            data(5, 300);
            end(CTL_KCR_FAILED, 0, 0, 0);
        } else {
            serve(i, V[i - 2], i == 6 ? 200000 : 1000);
        }
    }
    g_begin = 0;
    CHECK(asked() == 0 && status(0) == CTL_ST_OK && files() == 1 && got(0, CTL_T_ZONES, &n) && n == 3 * (12u + 52));
    memcpy(id, got(0, CTL_T_BATCH, NULL), 48);
    uint8_t *const p = content(0, REPL_OBJ_BATCH, id, &n);
    size_t at = 0;
    for (i = 2; i < 7; i++) {
        unsigned is;
        if (i == 4) continue;
        at += batch_zone(p + at, n - at, &is, &st, zid);
        uint8_t w[48] = { 0 };
        if (i != 5) id_of(i, V[i - 2], w);
        CHECK(is == i && st == (i == 5) && memcmp(zid, w, 48) == 0);
    }
    CHECK(at == n);
    const ctl_iov_t v = { p, n };
    uint8_t is[48];
    CHECK(ctl_hash(C, &v, 1, is) == CTL_OK && memcmp(is, id, 48) == 0);
    free(p);
    /* the same plan again: the same batch, and nobody is asked, whatever the peer says that it wants and has.  4 and 5 are not in it, and the manifest has them: so the peer knows that they are
     * not gone.  In the other feed it is made again, because it is not exactly what the manifest there has */
    plan_call(0, 1, "one");
    CHECK(status(0) == CTL_ST_OK && memcmp(got(0, CTL_T_BATCH, NULL), id, 48) == 0 && asked() == 0);
    /* how old each version is: as the server has said it when it gave the zone, and older by the time that the batch is there */
    static const uint32_t AGE[] = { 10, 11, CTL_AGE_NONE };
    for (int later = 0; later < 2; later++) {
        const uint8_t *const z = got(0, CTL_T_ZONES, &n);
        for (unsigned k = 0; k < 3; k++) CHECK(ctl_get32(z + k * 64 + 60) == (k == 2 ? CTL_AGE_NONE : AGE[k] + (later ? 1000 : 0)));
        if (later) break;
        g_mono += 1000 * CTL_SEC;
        plan_call(0, 1, "one");
        CHECK(status(0) == CTL_ST_OK && memcmp(got(0, CTL_T_BATCH, NULL), id, 48) == 0 && asked() == 0);
    }
    memset(g_plan + nm(2).n, 0x33, 96);
    plan_call(0, 0, "one");
    CHECK(status(0) == CTL_ST_OK && memcmp(got(0, CTL_T_BATCH, NULL), id, 48) == 0 && asked() == 0 && files() == 1);
    CHECK(there(0, 4) && there(0, 5));
    plan_call(0, 0, "two");
    CHECK(!A[0].done && asked() == CTL_KCR_WANT && W.feed == 1);
    for (i = 2; i < 7; i++) {
        end(CTL_KCR_NOT_THERE, 0, 0, 0);
        CHECK(asked() == (i < 6 ? CTL_KCR_WANT : 0));
    }
    CHECK(status(0) == CTL_ST_OK && A[0].len == 0 && files() == 1);      /* nothing of it is there: no batch */
    /* one that is exact is shared between feeds, and goes with the last of them */
    plan_of(0, 0, "one", 9, 1);
    CHECK(asked() == CTL_KCR_WANT);
    serve(9, 1, 1009);
    CHECK(asked() == 0 && status(0) == CTL_ST_OK);
    memcpy(id, got(0, CTL_T_BATCH, NULL), 48);
    CHECK(ctl_get32(got(0, CTL_T_ZONES, NULL) + 12 + 48) == 0);
    obj_t x;
    CHECK(fetch(&x, 2, REPL_OBJ_BATCH, id, CHUNK) == CTL_ERR_NOT_FOUND);
    plan_call(0, 0, "two");
    CHECK(status(0) == CTL_ST_OK && memcmp(got(0, CTL_T_BATCH, NULL), id, 48) == 0 && files() == 2);
    CHECK(ctl_get32(got(0, CTL_T_ZONES, NULL) + 12 + 48) == CTL_AGE_NONE);         /* (it is known of the zone of the first feed) */
    CHECK(fetch(&x, 1, REPL_OBJ_BATCH, id, CHUNK) == CTL_OK);
    feed(0, "other", 0, 2);
    feed(1, "two", 0, 1);
    feeds(2);
    turn();
    uint8_t c[8];
    CHECK(files() == 1 && x.io.read(x.io.arg, 0, c, 8) == CTL_ERR);      /* p1 has lost it */
    fetch_end(&x);
    CHECK(fetch(&x, 0, REPL_OBJ_BATCH, id, CHUNK) == CTL_OK);
    feeds(0);
    turn();
    CHECK(files() == 0 && x.io.read(x.io.arg, 0, c, 8) == CTL_ERR);
    fetch_end(&x);
    CHECK(fetch(&x, 0, REPL_OBJ_BATCH, id, CHUNK) == CTL_ERR_NOT_FOUND);
    stop();
}

/* Whom a reload gives a feed.  what a peer hears of it: nothing (no manifest, no changes, no zone, no object), or all of it */
static bool nothing_of(unsigned peer, const char *f, const uint8_t root[48], const uint8_t batch[48], unsigned zone_no) {
    obj_t x;
    req(f);
    call(9, peer, CTL_OP_REPL_HEAD);
    CHECK(status(9) == CTL_ST_OK);
    const bool head = A[9].len == 0;
    with(CTL_T_MANIFEST, root, 48);
    call(9, peer, CTL_OP_REPL_CHANGES);
    const bool changed = status(9) == CTL_ST_PRECONDITION;
    plan_of(9, peer, f, zone_no, 1);
    const bool planned = A[9].done && status(9) == CTL_ST_OK && A[9].len == 0;
    const int a = fetch(&x, peer, REPL_OBJ_ROOT, root, CHUNK);
    if (a == CTL_OK) fetch_end(&x);
    const int b = fetch(&x, peer, REPL_OBJ_BATCH, batch, CHUNK);
    if (b == CTL_OK) fetch_end(&x);
    if (head != changed || head != planned || (head ? a == CTL_OK || b == CTL_OK : a == CTL_ERR_NOT_FOUND || b == CTL_ERR_NOT_FOUND)) {      /* (BUSY: it fetches two already) */
        printf("FAIL p%u: head %d, changes %d, plan %d, root %d, batch %d\n", peer, head, changed, planned, a, b);
        exit(1);
    }
    return head;
}

static void others(void) {
    uint8_t root[48], batch[48], c[8], ms[4];
    obj_t x, y;
    size_t n;
    /* p0 has the feed, a batch of it, and is fetching both */
#define BEFORE() do { \
        start(); \
        feed(0, "one", 0, 1); \
        feeds(1); \
        for (unsigned i = 1; i < 5; i++) zone(0, i, 1, 1000); \
        complete(0); \
        plan_of(0, 0, "one", 1, 1); \
        CHECK(asked() == CTL_KCR_WANT); \
        serve(1, 1, 1000); \
        turn(); \
        memcpy(batch, got(0, CTL_T_BATCH, &n), 48); \
        memcpy(root, R->feed[0].id, 48); \
        CHECK(!nothing_of(0, "one", root, batch, 1) && fetch(&x, 0, REPL_OBJ_BATCH, batch, CHUNK) == CTL_OK && fetch(&y, 0, REPL_OBJ_ROOT, root, CHUNK) == CTL_OK); \
        CHECK(x.io.read(x.io.arg, 0, c, 8) == CTL_OK && y.io.read(y.io.arg, 0, c, 8) == CTL_OK); \
    } while (0)
#define AFTER() do { fetch_end(&x); fetch_end(&y); g_def = 1; stop(); } while (0)

    /* the feed has another definition and another peer: the new one gets nothing of the old set, whatever it asks, before the first whole set; p0 has nothing more either */
    BEFORE();
    g_def = 2;
    feed(0, "one", 1, 1);
    feeds(1);
    turn();
    CHECK(nothing_of(1, "one", root, batch, 1) && files() == 0);
    CHECK(x.io.read(x.io.arg, 0, c, 8) == CTL_ERR && y.io.read(y.io.arg, 0, c, 8) == CTL_ERR);
    zone(0, 2, 1, 1000);
    turn();
    CHECK(nothing_of(1, "one", root, batch, 1));
    complete(0);
    req("one");
    call(0, 1, CTL_OP_REPL_HEAD);
    CHECK(status(0) == CTL_ST_OK && memcmp(got(0, CTL_T_MANIFEST, NULL), R->feed[0].id, 48) == 0 && memcmp(R->feed[0].id, root, 48) != 0);
    plan_of(0, 1, "one", 1, 1);                  /* 1 is in this feed no more */
    CHECK(status(0) == CTL_ST_OK && A[0].len == 0);
    AFTER();

    /* another definition, the same peer: it waits like a new one, what it is fetching ends, and so does a batch that is being made.  A HEAD that waits goes on to the first set */
    BEFORE();
    ctl_put32(ms, 60000);
    req("one");
    with(CTL_T_MANIFEST, root, 48);
    with(CTL_T_WAIT, ms, 4);
    call(1, 0, CTL_OP_REPL_HEAD);
    plan_of(2, 0, "one", 3, 1);
    CHECK(asked() == CTL_KCR_WANT);
    begin();
    g_def = 2;
    feed(0, "one", 0, 1);
    feeds(1);
    CHECK(asked() == CTL_KCR_CANCEL && !A[1].done);
    data(3, 1000);
    end(CTL_KCR_OK, 3, 1, 1000);
    turn();
    CHECK(status(2) == CTL_ST_NOT_FOUND && !A[1].done && files() == 0 && nothing_of(0, "one", root, batch, 1));
    CHECK(status(1) == CTL_ST_OK && A[1].len == 0);      /* (it has asked again, 13.5) */
    req("one");
    with(CTL_T_MANIFEST, root, 48);
    with(CTL_T_WAIT, ms, 4);
    call(1, 0, CTL_OP_REPL_HEAD);
    turn();
    CHECK(!A[1].done);
    CHECK(x.io.read(x.io.arg, 0, c, 8) == CTL_ERR && y.io.read(y.io.arg, 0, c, 8) == CTL_ERR);
    complete(0);                                 /* an empty one: the HEAD that waits has its answer */
    CHECK(status(1) == CTL_ST_OK && memcmp(got(1, CTL_T_MANIFEST, NULL), R->feed[0].id, 48) == 0);
    AFTER();

    /* only the peers are others: who stays goes on at once, with all of it; the new one waits for the next whole set, because a zone may have left with the same reload.  Nothing is thrown away */
    BEFORE();
    feed(0, "one", 0, 2);
    feeds(1);
    gone(0, 4);
    turn();
    CHECK(!nothing_of(0, "one", root, batch, 1) && nothing_of(1, "one", root, batch, 1) && files() == 1);
    CHECK(x.io.read(x.io.arg, 0, c, 8) == CTL_OK && y.io.read(y.io.arg, 0, c, 8) == CTL_OK);
    ctl_put32(ms, 60000);
    req("one");
    with(CTL_T_WAIT, ms, 4);
    call(1, 1, CTL_OP_REPL_HEAD);
    CHECK(!A[1].done);
    feed(0, "one", 0, 2);                        /* (another reload before that set changes nothing) */
    feeds(1);
    turn();
    CHECK(!A[1].done);
    complete(0);
    CHECK(status(1) == CTL_ST_OK && memcmp(got(1, CTL_T_MANIFEST, NULL), R->feed[0].id, 48) == 0 && memcmp(R->feed[0].id, root, 48) != 0);
    memcpy(root, R->feed[0].id, 48);
    plan_of(0, 1, "one", 1, 1);                  /* the batch that p0 has ordered: it is exactly this content, so nobody is asked */
    CHECK(status(0) == CTL_ST_OK && memcmp(got(0, CTL_T_BATCH, NULL), batch, 48) == 0 && asked() == 0);
    CHECK(fetch(&(obj_t){ 0 }, 2, REPL_OBJ_BATCH, batch, CHUNK) == CTL_ERR_NOT_FOUND);
    /* a peer that is taken out while it fetches, asks and waits: all of it ends at once */
    req("one");
    with(CTL_T_MANIFEST, root, 48);
    with(CTL_T_WAIT, ms, 4);
    call(1, 0, CTL_OP_REPL_HEAD);
    plan_of(2, 0, "one", 2, 1);
    CHECK(asked() == CTL_KCR_WANT && !A[1].done);
    feed(0, "one", 1, 1);
    feeds(1);
    turn();
    CHECK(status(1) == CTL_ST_NOT_FOUND && x.io.read(x.io.arg, 0, c, 8) == CTL_ERR && y.io.read(y.io.arg, 0, c, 8) == CTL_ERR);
    serve(2, 1, 1000);
    turn();
    CHECK(status(2) == CTL_ST_NOT_FOUND);
    AFTER();

    /* taken out and put in again: it is a new one */
    BEFORE();
    feed(0, "one", 1, 1);
    feeds(1);
    feed(0, "one", 0, 1);
    feeds(1);
    turn();
    CHECK(nothing_of(0, "one", root, batch, 1) && x.io.read(x.io.arg, 0, c, 8) == CTL_ERR && y.io.read(y.io.arg, 0, c, 8) == CTL_ERR);
    AFTER();

    /* the feed goes, and comes again under the same name and definition */
    BEFORE();
    feeds(0);
    feed(0, "one", 0, 1);
    feeds(1);
    turn();
    CHECK(nothing_of(0, "one", root, batch, 1) && files() == 0 && x.io.read(x.io.arg, 0, c, 8) == CTL_ERR && y.io.read(y.io.arg, 0, c, 8) == CTL_ERR);
    AFTER();

    /* two feeds with the same name of a zone and another content: a batch of the one is none of the other, although somebody there knows the plan */
    BEFORE();
    feed(0, "one", 0, 1);
    feed(1, "two", 1, 1);
    feeds(2);
    zone(1, 1, 2, 1000);
    complete(1);
    plan_of(1, 1, "two", 1, 1);
    CHECK(!A[1].done && asked() == CTL_KCR_WANT && W.feed == 1);
    serve(1, 2, 1000);
    turn();
    CHECK(status(1) == CTL_ST_OK && memcmp(got(1, CTL_T_BATCH, NULL), batch, 48) != 0 && fetch(&(obj_t){ 0 }, 1, REPL_OBJ_BATCH, batch, CHUNK) == CTL_ERR_NOT_FOUND);
    AFTER();
#undef BEFORE
#undef AFTER
}

/* Which batches a peer can fetch, when it knows their ids */
static int got_batch(unsigned peer, const uint8_t id[48]) {
    obj_t x;
    const int rc = fetch(&x, peer, REPL_OBJ_BATCH, id, CHUNK);
    if (rc == CTL_OK) fetch_end(&x);
    return rc;
}
static void whose_batch(void) {
    uint8_t a[48], b[48], c[48];
    two_feeds();
    /* a zone leaves the one feed and stays in the other one; a batch without it is not touched */
    plan_of(1, 1, "one", 3, 1);
    CHECK(asked() == CTL_KCR_WANT);
    serve(3, 1, 1003);
    turn();
    memcpy(a, got(1, CTL_T_BATCH, NULL), 48);
    plan_of(1, 1, "one", 4, 1);
    CHECK(asked() == CTL_KCR_WANT);
    serve(4, 1, 1004);
    turn();
    memcpy(b, got(1, CTL_T_BATCH, NULL), 48);
    plan_of(0, 0, "two", 3, 1);
    CHECK(status(0) == CTL_ST_OK && memcmp(got(0, CTL_T_BATCH, NULL), a, 48) == 0 && got_batch(1, a) == CTL_OK && got_batch(0, a) == CTL_OK);
    gone(0, 3);
    complete(0);
    CHECK(got_batch(1, a) == CTL_ERR_NOT_FOUND && got_batch(1, b) == CTL_OK && got_batch(0, a) == CTL_OK && files() == 2);
    gone(1, 3);
    complete(1);
    CHECK(got_batch(0, a) == CTL_ERR_NOT_FOUND && files() == 1);
    /* one that leaves while its batch is being made: the batch is thrown away, and the peer asks again */
    g_plan_len = 0;
    want(5, 1);
    want(6, 1);
    plan_call(1, 1, "one");
    CHECK(asked() == CTL_KCR_WANT);
    serve(5, 1, 1005);
    CHECK(asked() == CTL_KCR_WANT);
    gone(0, 5);
    complete(0);
    serve(6, 1, 1006);
    CHECK(asked() == 0 && status(1) == CTL_ST_BUSY && files() == 1);
    /* ... while the server is at it, which has read the zone before it left: also then.  And one that it is not at yet is not asked for any more, and the others come */
    plan_of(1, 1, "one", 8, 1);
    CHECK(asked() == CTL_KCR_WANT);
    gone(0, 8);
    complete(0);
    serve(8, 1, 1008);
    CHECK(asked() == 0 && status(1) == CTL_ST_BUSY && files() == 1);
    g_plan_len = 0;
    for (unsigned i = 9; i < 12; i++) want(i, 1);
    plan_call(1, 1, "one");
    CHECK(asked() == CTL_KCR_WANT && W.zone[5] == '9');
    gone(0, 10);
    complete(0);
    serve(9, 1, 1009);
    CHECK(asked() == CTL_KCR_WANT && W.zone[4] == '1' && W.zone[5] == '1');
    serve(11, 1, 1011);
    size_t n;
    CHECK(asked() == 0 && status(1) == CTL_ST_OK && got(1, CTL_T_ZONES, &n) && n == nm(9).n + nm(11).n + 2u * 52 && files() == 2);
    gone(0, 9);
    complete(0);
    CHECK(files() == 1);
    /* a peer that is new gets a batch of the time before it only after its own plan has found it: 7 has another version by now, 4 has not */
    plan_of(1, 1, "one", 7, 1);
    CHECK(asked() == CTL_KCR_WANT);
    serve(7, 1, 1007);
    turn();
    memcpy(c, got(1, CTL_T_BATCH, NULL), 48);
    feed(0, "one", 0, 3);
    feed(1, "two", 0, 1);
    feeds(2);
    zone(0, 7, 2, 1007);
    complete(0);
    CHECK(got_batch(2, b) == CTL_ERR_NOT_FOUND && got_batch(2, c) == CTL_ERR_NOT_FOUND && got_batch(1, b) == CTL_OK && got_batch(1, c) == CTL_OK);
    plan_of(2, 2, "one", 4, 1);
    CHECK(status(2) == CTL_ST_OK && memcmp(got(2, CTL_T_BATCH, NULL), b, 48) == 0 && got_batch(2, b) == CTL_OK && got_batch(2, c) == CTL_ERR_NOT_FOUND);
    stop();
    /* the same content twice: in the one feed it is newer than the manifest, in the other one it is what the manifest has.  Each peer gets it */
    start();
    feed(0, "one", 0, 1);
    feed(1, "two", 1, 1);
    feeds(2);
    zone(0, 1, 1, 1000);
    zone(1, 1, 2, 1000);
    complete(0);
    complete(1);
    for (unsigned p = 0; p < 2; p++) {
        plan_of(p, p, p ? "two" : "one", 1, 1 + p);
        CHECK(asked() == CTL_KCR_WANT && W.feed == p);
        serve(1, 2, 1000);
        turn();
        memcpy(p ? b : a, got(p, CTL_T_BATCH, NULL), 48);
    }
    CHECK(memcmp(a, b, 48) == 0 && files() == 2 && got_batch(0, a) == CTL_OK && got_batch(1, a) == CTL_OK && got_batch(2, a) == CTL_ERR_NOT_FOUND);
    stop();
}

/* The line `key = ...` that comes next in the file of the vectors, as octets; what stands behind them, too */
static size_t vector(FILE *f, const char *key, uint8_t *out, size_t cap, char more[100]) {
    static char line[4096];
    const size_t k = strlen(key);
    size_t n = 0;
    do CHECK(fgets(line, sizeof(line), f)); while (strncmp(line, key, k) != 0 || strncmp(line + k, " = ", 3) != 0);
    const char *p = line + k + 3;
    for (unsigned x; sscanf(p, "%2x", &x) == 1 && p[0] != ' '; p += 2) {
        CHECK(n < cap);
        out[n++] = (uint8_t)x;
    }
    if (more) more[strcspn(strcpy(more, *p == ' ' ? p + 1 : ""), "\r\n")] = '\0';
    return n;
}
static size_t object(uint16_t type, const uint8_t id[48], uint8_t *out, size_t cap) {
    obj_t x;
    CHECK(fetch(&x, 1, type, id, CHUNK) == CTL_OK && x.d.total_len <= cap && x.io.read(x.io.arg, 0, out, x.d.total_len) == CTL_OK);
    fetch_end(&x);
    return x.d.total_len;
}

/* tests/vectors/kdctl1_objects.txt (docs/kdctl1-spec.md 13.5), with the frames of a server that sends the same zones */
static void vectors(void) {
    static uint8_t b[CTL_KCR_MAX], content_is[4000], x[4000];
    uint8_t name[2][64], id[2][48], v[48];
    size_t nl[2], n, m, size = 0;
    char more[100];
    FILE *const f = fopen("tests/vectors/kdctl1_objects.txt", "rb");
    CHECK(f);
    start();
    feed(0, "one", 0, 2);
    feeds(1);
    nl[0] = vector(f, "zone", name[0], 64, more);
    CHECK(strcmp(more, "broken") == 0);
    memset(id[0], 7, 48);
    /* the second zone stands behind the piece of the first one, and what is in it has to be known first */
    const long at = ftell(f);
    nl[1] = vector(f, "zone", name[1], 64, more);
    for (int i = 0; i < 48; i++) CHECK(sscanf(more + 2 * i, "%2hhx", &id[1][i]) == 1);
    for (int i = 0; i < 2; i++) size += vector(f, "piece", x, sizeof(x), NULL);
    for (int i = 0; i < 2; i++) raw(b, ctl_kcr_put_zone(b, 0, name[i], nl[i], 1, i ? size : 5, id[i]));
    complete(0);
    g_plan_len = 0;
    for (int i = 0; i < 2; i++) {
        memcpy(g_plan + g_plan_len, name[i], nl[i]);
        memcpy(g_plan + g_plan_len + nl[i], id[i], 48);
        memset(g_plan + g_plan_len + nl[i] + 48, 0, 48);
        g_plan_len += nl[i] + 96;
    }
    plan_call(1, 1, "one");
    CHECK(fseek(f, at, SEEK_SET) == 0);
    for (int i = 0; i < 2; i++) {
        CHECK(asked() == CTL_KCR_WANT && W.zone_len == nl[i] && memcmp(W.zone, name[i], nl[i]) == 0);
        begin();
        for (int k = 0; k <= i; k++) {
            n = vector(f, "piece", b + CTL_KCR_HDR + 8, 4000, NULL);
            (void)ctl_kcr_put_data(b, W.token, n);
            raw(b, CTL_KCR_HDR + 8 + n);
        }
        raw(b, ctl_kcr_put_end(b, W.token, i ? CTL_KCR_OK : CTL_KCR_FAILED, i ? size : 0, id[i]));
    }
    CHECK(asked() == 0 && status(1) == CTL_ST_OK);
    n = vector(f, "content", content_is, sizeof(content_is), NULL);
    CHECK(vector(f, "id", v, 48, NULL) == 48 && memcmp(got(1, CTL_T_BATCH, NULL), v, 48) == 0);
    uint8_t *const p = content(1, REPL_OBJ_BATCH, v, &m);
    CHECK(m == n && memcmp(p, content_is, n) == 0);
    free(p);
    m = vector(f, "object", x, sizeof(x), NULL);     /* (the packed octets can be others with another zlib) */
    uLongf l = sizeof(b);
    CHECK(object(REPL_OBJ_BATCH, v, b, sizeof(b)) > OBJ_HDR && memcmp(b, x, OBJ_HDR) == 0);
    CHECK(uncompress(b, &l, x + OBJ_HDR, (uLong)(m - OBJ_HDR)) == Z_OK && l == n && memcmp(b, content_is, n) == 0);
    /* the bucket of the second zone does not get smaller, and is sent as it is */
    (void)vector(f, "id", v, 48, NULL);
    m = vector(f, "object", x, sizeof(x), NULL);
    CHECK(object(REPL_OBJ_BUCKET, v, b, sizeof(b)) == m && memcmp(b, x, m) == 0);
    fclose(f);
    stop();
}

/* A plan of many buckets is looked up in pieces, and between two of them a zone that was found leaves the feed.  There is a batch with just this plan, for another feed and another peer: this one does not
 * get it, but a batch without the zone */
static void left_between(void) {
    uint8_t a[48];
    static bool seen[KRM_BUCKETS];
    unsigned in[500], n = 0;
    obj_t x;
    memset(seen, 0, sizeof(seen));
    start();
    feed(0, "one", 0, 1);
    feed(1, "two", 1, 1);
    feeds(2);
    for (unsigned i = 0; i < 6000; i++) zone(0, i, 1, 100), zone(1, i, 1, 100);
    complete(0);
    complete(1);
    for (unsigned i = 0; i < 6000 && n < 500; i++) {
        const nm_t z = nm(i);
        uint8_t w[CTL_KCR_NAME_MAX];
        memcpy(w, z.w, z.n);
        const int k = krm_bucket_of(w, z.n);
        if (k >= 0 && !seen[k]) seen[k] = true, in[n++] = i;
    }
    CHECK(n == 500);
    g_plan_len = 0;
    for (unsigned i = 0; i < n; i++) want(in[i], 1);
    plan_call(0, 0, "one");
    for (unsigned i = 0; i < n; i++) {
        CHECK(asked() == CTL_KCR_WANT);
        serve(in[i], 1, 100);
    }
    CHECK(asked() == 0 && status(0) == CTL_ST_OK);
    memcpy(a, got(0, CTL_T_BATCH, NULL), 48);
    CHECK(got_batch(0, a) == CTL_OK && got_batch(1, a) == CTL_ERR_NOT_FOUND);
    plan_call(1, 1, "two");
    CHECK(R->job[0].order && R->job[0].reading && R->job[0].len > 0 && R->job[0].at < R->job[0].plan && !A[1].done);
    gone(1, in[0]);
    complete(1);
    CHECK(!there(1, in[0]) && there(0, in[0]) && got_batch(1, a) == CTL_ERR_NOT_FOUND);
    for (unsigned i = 1; i < n; i++) {
        CHECK(asked() == CTL_KCR_WANT && W.feed == 1 && memcmp(W.zone, nm(in[i]).w, nm(in[i]).n) == 0);
        serve(in[i], 1, 100);
    }
    CHECK(asked() == 0 && status(1) == CTL_ST_OK && memcmp(got(1, CTL_T_BATCH, NULL), a, 48) != 0 && got_batch(1, a) == CTL_ERR_NOT_FOUND && got_batch(0, a) == CTL_OK);
    CHECK(fetch(&x, 1, REPL_OBJ_BATCH, got(1, CTL_T_BATCH, NULL), CHUNK) == CTL_OK);
    fetch_end(&x);
    stop();
    /* a zone leaves before the server is asked for it, and the batch is made without it.  The same plan for a feed that still has the zone: that batch is not the whole one, and another is made */
    start();
    feed(0, "one", 0, 1);
    feed(1, "two", 1, 1);
    feeds(2);
    for (unsigned i = 0; i < 4; i++) zone(0, i, 1, 100), zone(1, i, 1, 100);
    complete(0);
    complete(1);
    g_plan_len = 0;
    for (unsigned i = 1; i < 4; i++) want(i, 1);
    plan_call(0, 0, "one");
    CHECK(asked() == CTL_KCR_WANT && W.feed == 0 && W.zone[5] == '1');
    gone(0, 2);
    complete(0);
    serve(1, 1, 100);
    CHECK(asked() == CTL_KCR_WANT && W.zone[5] == '3');
    serve(3, 1, 100);
    size_t len;
    CHECK(asked() == 0 && status(0) == CTL_ST_OK && got(0, CTL_T_ZONES, &len) && len == 2 * (nm(1).n + 52u));
    memcpy(a, got(0, CTL_T_BATCH, NULL), 48);
    plan_call(1, 1, "two");
    for (unsigned i = 1; i < 4; i++) {
        CHECK(asked() == CTL_KCR_WANT && W.feed == 1 && W.zone[5] == '0' + i);
        serve(i, 1, 100);
    }
    CHECK(asked() == 0 && status(1) == CTL_ST_OK && got(1, CTL_T_ZONES, &len) && len == 3 * (nm(1).n + 52u) && memcmp(got(1, CTL_T_BATCH, NULL), a, 48) != 0 && got_batch(1, a) == CTL_ERR_NOT_FOUND);
    stop();
}

static void plans(void) {
    const nm_t a = nm(1);
    size_t n;
    two_feeds();
    zone(0, 40, 1, REPL_ALONE + 1);
    zone(0, 41, 1, REPL_ALONE);
    for (unsigned i = 50; i < 66; i++) zone(0, i, 1, REPL_ALONE);
    zone(0, 70, 0, 0);
    complete(0);
    /* not a plan */
    req("one");
    call(0, 0, CTL_OP_REPL_PLAN);
    CHECK(status(0) == CTL_ST_BAD_REQUEST);
    g_plan_len = 0;
    plan_call(0, 0, "one");                      /* empty */
    CHECK(status(0) == CTL_ST_BAD_REQUEST);
    want(1, 1);
    want(1, 1);
    plan_call(0, 0, "one");                      /* twice */
    CHECK(status(0) == CTL_ST_BAD_REQUEST);
    g_plan_len = 0;
    want(2, 1);
    want(1, 1);
    plan_call(0, 0, "one");                      /* out of order */
    CHECK(status(0) == CTL_ST_BAD_REQUEST);
    g_plan_len = 0;
    want(1, 1);
    for (n = g_plan_len - 1; n > 0; n--) {       /* cut */
        g_plan_len = n;
        plan_call(0, 0, "one");
        CHECK(status(0) == CTL_ST_BAD_REQUEST);
    }
    g_plan_len = 0;
    for (unsigned i = 0; i < 501; i++) want(i, 1);
    plan_call(0, 0, "one");
    CHECK(status(0) == CTL_ST_BAD_REQUEST);
    memset(g_plan, 64, 200);                     /* a label that is too long; a name without an end */
    g_plan_len = 200;
    plan_call(0, 0, "one");
    CHECK(status(0) == CTL_ST_BAD_REQUEST);
    memset(g_plan, 1, 400);
    g_plan_len = 400;
    plan_call(0, 0, "one");
    CHECK(status(0) == CTL_ST_BAD_REQUEST);
    /* nothing of it is there */
    g_plan_len = 0;
    want(70, 1);
    want(80, 1);
    plan_call(0, 0, "one");
    CHECK(status(0) == CTL_ST_OK && A[0].len == 0);
    /* a large zone is alone, also when it does not come first; 16 MiB are the most */
    g_plan_len = 0;
    want(40, 1);
    want(41, 1);
    plan_call(0, 0, "one");
    CHECK(asked() == CTL_KCR_WANT && R->b.j->len == a.n + 96u && W.zone[3] == '0' && W.zone[4] == '4' && W.zone[5] == '0');
    /* it cannot be read now: that is not the end of the plan.  Another peer that waits for the same batch can have another plan: it asks again */
    g_plan_len = 0;
    want(40, 1);
    feed(0, "one", 0, 2);
    feed(1, "two", 0, 1);
    feeds(2);
    plan_call(1, 1, "one");
    end(CTL_KCR_FAILED, 0, 0, 0);
    CHECK(asked() == CTL_KCR_WANT && !A[0].done && W.zone[4] == '4' && W.zone[5] == '1' && status(1) == CTL_ST_BUSY);
    serve(41, 1, 1000);
    CHECK(asked() == 0 && status(0) == CTL_ST_OK && got(0, CTL_T_ZONES, &n) && n == nm(41).n + 52u);
    g_plan_len = 0;
    want(1, 1);
    want(40, 1);
    want(41, 1);
    for (unsigned i = 50; i < 66; i++) want(i, 1);
    plan_call(0, 0, "one");
    n = 0;
    while (asked() == CTL_KCR_WANT) {
        end(CTL_KCR_NOT_THERE, 0, 0, 0);
        n++;
    }
    CHECK(n == 19 && status(0) == CTL_ST_OK && A[0].len == 0);      /* 1, 41 and fourteen more; 40; the last two.  Only then nothing of the plan is there */
    /* one at a time for a peer; two peers with the same plan wait for one batch; eight wait at most */
    for (unsigned i = 0; i < 10; i++) snprintf(P->peer[i].name, sizeof(P->peer[i].name), "p%u", i);
    static uint8_t f[CTL_KCR_MAX];
    char nn[10][8], *v[10];
    for (unsigned i = 0; i < 10; i++) snprintf(v[i] = nn[i], 8, "p%u", i);
    raw(f, ctl_kcr_put_feed(f, 0, g_def, "one", v, 10));
    feeds(1);
    complete(0);
    plan_of(0, 0, "one", 1, 1);
    CHECK(asked() == CTL_KCR_WANT);
    plan_of(1, 0, "one", 2, 1);
    CHECK(status(1) == CTL_ST_BUSY);
    plan_of(1, 1, "one", 1, 1);
    plan_of(2, 1, "one", 2, 1);
    CHECK(!A[1].done && status(2) == CTL_ST_BUSY);
    for (unsigned i = 2; i < 10; i++) plan_of(i, i, "one", i, 1);
    CHECK(!A[8].done && status(9) == CTL_ST_BUSY);
    serve(1, 1, 1001);
    CHECK(asked() == CTL_KCR_WANT && status(0) == CTL_ST_OK && status(1) == CTL_ST_OK && A[0].len == A[1].len && !A[2].done);
    /* they come in their order.  Nobody waits for 3 any more: it is given up in the middle, and its place is taken until then */
    CHECK(W.zone[5] == '2');
    end(CTL_KCR_NOT_THERE, 0, 0, 0);
    CHECK(asked() == CTL_KCR_WANT && W.zone[5] == '3');
    begin();
    data(3, 70000);
    P->rpc.call[3].answered = true;
    CHECK(asked() == CTL_KCR_CANCEL && status(3) == CTL_ST_TIMEOUT && asked() == 0);
    plan_of(3, 3, "one", 3, 1);
    CHECK(status(3) == CTL_ST_BUSY);
    data(3, 10);                                 /* (it was under way) */
    end(CTL_KCR_FAILED, 0, 0, 0);
    CHECK(asked() == CTL_KCR_WANT && W.zone[5] == '4' && files() == 3);
    /* one that nobody waits for before it was begun; the feed goes in the middle */
    P->rpc.call[5].s = NULL;
    end(CTL_KCR_NOT_THERE, 0, 0, 0);
    CHECK(asked() == CTL_KCR_WANT && W.zone[5] == '6' && status(5) == CTL_ST_TIMEOUT);
    begin();
    feed(0, "new", 0, 5);
    feeds(1);
    CHECK(asked() == CTL_KCR_CANCEL);
    end(CTL_KCR_OK, 6, 1, 1);
    CHECK(asked() == 0 && status(6) == CTL_ST_NOT_FOUND && status(7) == CTL_ST_NOT_FOUND && status(8) == CTL_ST_NOT_FOUND && files() == 0);
    stop();
}

/* a batch with one zone of n octets for the peer; the status */
static uint16_t made(unsigned peer, unsigned i, size_t n) {
    plan_of(peer, peer, "one", i, 1);
    if (A[peer].done) return status(peer);
    if (asked() == CTL_KCR_WANT) {
        begin();
        data(i, n);
        const int c = asked();                   /* (CANCEL, when there is no room) */
        end(CTL_KCR_OK, i, 1, n);
        CHECK(asked() == 0 && (c == 0) == (status(peer) == CTL_ST_OK));
    }
    return status(peer);
}

/* What a peer can take from the others: the two places that it has, and no more */
static void places(void) {
    obj_t x, y, z;
    uint8_t a[48], b[48], root[48];
    two_feeds();
    memcpy(root, R->feed[0].id, 48);
    /* an object that nobody reads was made for nothing, and holds its place for a second.  One that was read does not, and neither does a batch, which is there already */
    for (int i = 0; i < 5; i++) {
        CHECK(fetch(&x, 1, REPL_OBJ_ROOT, root, CHUNK) == CTL_OK);
        fetch_end(&x);
    }
    CHECK(fetch(&x, 1, REPL_OBJ_ROOT, root, CHUNK) == CTL_OK);
    x.t->end(x.t->arg, x.o, CTL_BULK_ABORTED, 0);
    for (int i = 0; i < 5; i++) {                /* a line that broke: the peer goes on at once with its other place */
        CHECK(fetch(&x, 1, REPL_OBJ_ROOT, root, CHUNK) == CTL_OK);
        fetch_end(&x);
    }
    CHECK(fetch(&x, 1, REPL_OBJ_ROOT, root, CHUNK) == CTL_OK);
    x.t->end(x.t->arg, x.o, CTL_BULK_ABORTED, 0);
    CHECK(fetch(&x, 1, REPL_OBJ_ROOT, root, CHUNK) == CTL_ERR_BUSY && fetch(&x, 0, REPL_OBJ_ROOT, root, CHUNK) == CTL_OK);
    fetch_end(&x);
    g_mono += 1100 * CTL_MSEC;
    CHECK(fetch(&x, 1, REPL_OBJ_ROOT, root, CHUNK) == CTL_OK && fetch(&y, 1, REPL_OBJ_ROOT, root, CHUNK) == CTL_OK);
    /* a peer without a free place does not learn that there is a batch of a feed that is not its own: the answer is the one for an id that nobody has */
    plan_of(0, 0, "two", 9, 1);
    CHECK(asked() == CTL_KCR_WANT);
    serve(9, 1, 1009);
    turn();
    memcpy(b, got(0, CTL_T_BATCH, NULL), 48);
    CHECK(fetch(&z, 1, REPL_OBJ_ROOT, root, CHUNK) == CTL_ERR_BUSY);
    CHECK(fetch(&z, 1, REPL_OBJ_BATCH, b, CHUNK) == CTL_ERR_NOT_FOUND && fetch(&z, 1, REPL_OBJ_BATCH, root, CHUNK) == CTL_ERR_NOT_FOUND);
    fetch_end(&x);
    fetch_end(&y);
    /* two batches of 1 MB, of 3 in all: one peer does not hold both, and there is room for another one */
    CHECK(made(0, 1, 2000000) == CTL_ST_OK);
    memcpy(a, got(0, CTL_T_BATCH, NULL), 48);
    CHECK(made(1, 2, 2000000) == CTL_ST_OK);
    memcpy(b, got(1, CTL_T_BATCH, NULL), 48);
    CHECK(fetch(&x, 0, REPL_OBJ_BATCH, a, CHUNK) == CTL_OK && fetch(&y, 0, REPL_OBJ_BATCH, a, CHUNK) == CTL_OK);      /* (twice the same one) */
    y.t->end(y.t->arg, y.o, CTL_BULK_ABORTED, 0);
    CHECK(fetch(&y, 0, REPL_OBJ_BATCH, b, CHUNK) == CTL_ERR_BUSY && fetch(&z, 1, REPL_OBJ_BATCH, b, CHUNK) == CTL_OK);
    fetch_end(&z);
    CHECK(made(1, 3, 2400000) == CTL_ST_OK);
    fetch_end(&x);
    stop();
}

static void spool(void) {
    obj_t x;
    uint8_t id[48];
    two_feeds();
    /* the disk: full in the middle of a write, no file can be made, no space (root has used the reserve), no inodes */
    t_no_write = 3;
    CHECK(made(0, 1, 500000) == CTL_ST_BUSY && files() == 0);
    t_no_open = 1;
    plan_of(0, 0, "one", 1, 1);
    CHECK(asked() == 0 && status(0) == CTL_ST_BUSY);
    CHECK(made(0, 2, 1000) == CTL_ST_OK && files() == 1);
    for (t_bavail = 0; t_bavail < 2; t_bavail++) {      /* (what is there goes first) */
        plan_of(0, 0, "one", 1, 1);
        CHECK(asked() == 0 && status(0) == CTL_ST_BUSY && files() == 0);
    }
    t_bavail = -1;
    t_ffree = 1000;
    plan_of(0, 0, "one", 1, 1);
    CHECK(asked() == 0 && status(0) == CTL_ST_BUSY);
    t_ffree = -1;
    /* 3 MB in all, half for a peer.  Its own oldest one goes first, but none that is being fetched */
    CHECK(made(0, 1, 1200000) == CTL_ST_OK);     /* about 600 KB */
    memcpy(id, got(0, CTL_T_BATCH, NULL), 48);
    g_mono++;
    CHECK(made(1, 2, 1200000) == CTL_ST_OK && made(0, 3, 1200000) == CTL_ST_OK && files() == 3);
    CHECK(fetch(&x, 0, REPL_OBJ_BATCH, id, CHUNK) == CTL_OK);
    CHECK(made(0, 4, 1200000) == CTL_ST_OK && files() == 3 && R->batch[0].number);
    CHECK(made(0, 5, 3000000) == CTL_ST_BUSY);   /* more than half */
    fetch_end(&x);
    /* no memory for the reading, no descriptor */
    t_no_memory = 1;
    CHECK(fetch(&x, 0, REPL_OBJ_BATCH, id, CHUNK) == CTL_ERR_BUSY);
    t_no_open = 1;
    CHECK(fetch(&x, 0, REPL_OBJ_BATCH, id, CHUNK) == CTL_ERR_BUSY);
    /* a chunk size below that of the hashes: ctrl_bulk_reg.c refuses it, because it is not taken over */
    CHECK(fetch(&x, 0, REPL_OBJ_BATCH, id, 16384) == CTL_OK && x.d.chunk_size == CHUNK);
    fetch_end(&x);
    /* every place taken: the oldest one goes */
    for (unsigned i = 0; i < REPL_BATCHES + 5; i++) {
        zone(0, 100 + i, 1, 10);
        complete(0);
        CHECK(made(0, 100 + i, 10) == CTL_ST_OK);
        g_mono++;
    }
    CHECK(files() == REPL_BATCHES);
    stop();
    /* the next start empties it */
    start();
    CHECK(files() == 0);
    stop();
    const int d = openat(g_dir, "spool", O_WRONLY | O_CREAT, 0600);
    CHECK(d == -1);                              /* (it is a directory) */
    for (int i = 1; i <= 2; i++) {               /* no memory at the start; no directory */
        t_no_memory = i;
        open_repl();
        CHECK(!R);
    }
    t_no_memory = 0;
    t_no_open = 1;
    open_repl();
    CHECK(!R);
}

/* the next line for the administrator, or QUIET */
static char g_line[1400];
static int says(void) { return ctrl_repl_says(R, (ctl_now_t){ g_mono, 0 }, g_line, sizeof(g_line)); }
static bool unavailable(unsigned i) {
    krm_entry_t e;
    const nm_t x = nm(i);
    CHECK(feed_find(&R->feed[0], x.w, x.n, &e));
    return e.state == KRM_UNAVAILABLE;
}
static uint16_t refused(unsigned i) {            /* a plan that finds no room */
    t_bavail = 0;
    plan_of(0, 0, "one", i, 1);
    CHECK(asked() == 0);
    t_bavail = -1;
    return status(0);
}

/* What the administrator hears of a feed that cannot be given out completely: after a minute, once for a reason, and when it is over */
/* How the peers stand, as `karictl remote feeds` says it */
static ctrl_repl_row_t peer_row(unsigned n) {
    ctrl_repl_row_t w = { .feed = NULL };
    unsigned i = 0;
    for (unsigned k = 0; k <= n; k++) if (!ctrl_repl_row(R, &i, (ctl_now_t){ g_mono, 0 }, &w)) w = (ctrl_repl_row_t){ .feed = NULL };
    return w;
}
static void ask_head(unsigned peer, const uint8_t *has) {
    req("one");
    if (has) with(CTL_T_MANIFEST, has, 48);
    call(4, peer, CTL_OP_REPL_HEAD);
    CHECK(status(4) == CTL_ST_OK);
}
static void standing(void) {
    start();
    CHECK(!peer_row(0).feed);
    feed(0, "one", 0, 2);
    feed(1, "two", 1, 1);
    feeds(2);
    turn();
    ctrl_repl_row_t w = peer_row(1);
    CHECK(strcmp(w.feed, "one") == 0 && strcmp(w.peer, "p1") == 0 && w.state == REPL_PEER_NO_LIST && w.asked == UINT64_MAX);
    w = peer_row(2);
    CHECK(strcmp(w.feed, "two") == 0 && strcmp(w.peer, "p1") == 0 && !peer_row(3).feed);
    zone(0, 1, 1, 10);
    complete(0);
    CHECK(peer_row(0).state == REPL_PEER_NEVER);
    ask_head(0, NULL);
    g_mono += 5 * CTL_SEC;
    w = peer_row(0);
    CHECK(w.state == REPL_PEER_BEHIND && w.asked == 5 && w.right == UINT64_MAX && w.fetches == 0 && peer_row(1).state == REPL_PEER_NEVER);
    obj_t x;
    CHECK(fetch(&x, 0, REPL_OBJ_ROOT, R->feed[0].id, CHUNK) == CTL_OK && peer_row(0).fetches == 1 && peer_row(1).fetches == 0);
    fetch_end(&x);
    uint8_t id[48];
    memcpy(id, R->feed[0].id, 48);
    ask_head(0, id);
    g_mono += 7 * CTL_SEC;
    w = peer_row(0);
    CHECK(w.state == REPL_PEER_OK && w.asked == 7 && w.right == 0 && w.fetches == 0);
    zone(0, 1, 2, 10);
    complete(0);
    w = peer_row(0);
    CHECK(w.state == REPL_PEER_BEHIND && w.right == 7);
    /* the peers are said again: that is forgotten of none that stays */
    feed(0, "one", 0, 3);
    feed(1, "two", 1, 1);
    feeds(2);
    complete(0);
    CHECK(peer_row(0).state == REPL_PEER_BEHIND && peer_row(0).right == 7 && peer_row(2).state == REPL_PEER_NEVER);
    g_mono += REPL_SILENT - 8 * CTL_SEC;
    CHECK(peer_row(0).state == REPL_PEER_BEHIND);
    g_mono += CTL_SEC;
    CHECK(peer_row(0).state == REPL_PEER_SILENT);
    stop();
}

/* REPL_CHANGES as steps: an answer that ends at the present manifest says how old that is, and the number of its list, as REPL_HEAD does at the same moment; one that ends before says how much is left */
static void since_then(unsigned c, unsigned peer, const uint8_t id[48]) {
    req("one");
    with(CTL_T_MANIFEST, id, 48);
    call(c, peer, CTL_OP_REPL_CHANGES);
}
static void steps_of(void) {
    uint8_t id[4][48], b[100];
    size_t n;
    const nm_t z7 = nm(7);
    start();
    feed(0, "one", 0, 2);
    feeds(1);
    for (int k = 0; k < 4; k++) {
        for (unsigned i = 0; i < 500; i++) zone(0, i, 1 + (unsigned)k, 100);
        raw(b, ctl_kcr_put_old(b, 0, z7.w, z7.n, 5000));
        raw(b, ctl_kcr_put_age(b, 0, 10 + (uint32_t)k));
        complete(0);
        memcpy(id[k], R->feed[0].id, 48);
    }
    for (int k = 0; k < 2; k++) {
        since_then(0, 0, id[k]);
        CHECK(status(0) == CTL_ST_OK && memcmp(got(0, CTL_T_MANIFEST, NULL), id[k + 1], 48) == 0 && got(0, CTL_T_ZONES, &n) && n == 500 * (12u + 1 + 12 + 48));
        CHECK(ctl_get32(got(0, CTL_T_LEFT, NULL)) == 500u * (unsigned)(2 - k) && ctl_get32(got(0, CTL_T_AGE, NULL)) == 11u + (unsigned)k && !got(0, CTL_T_TIMES, NULL));       /* (its own age, and not that of the present one) */
    }
    g_mono += 7 * CTL_SEC;
    since_then(0, 0, id[2]);
    req("one");
    call(1, 1, CTL_OP_REPL_HEAD);
    CHECK(status(0) == CTL_ST_OK && memcmp(got(0, CTL_T_MANIFEST, NULL), id[3], 48) == 0 && !got(0, CTL_T_LEFT, NULL) && ctl_get32(got(0, CTL_T_AGE, NULL)) == 20);
    CHECK(memcmp(got(0, CTL_T_TIMES, NULL), got(1, CTL_T_TIMES, NULL), 8) == 0 && memcmp(got(0, CTL_T_AGE, NULL), got(1, CTL_T_AGE, NULL), 4) == 0);
    /* what is said for the next manifest is not in an answer about this one */
    zone(0, 3, 9, 100);
    raw(b, ctl_kcr_put_age(b, 0, 1));
    turn();
    since_then(0, 0, id[2]);
    CHECK(status(0) == CTL_ST_OK && memcmp(got(0, CTL_T_MANIFEST, NULL), id[3], 48) == 0 && !got(0, CTL_T_LEFT, NULL) && ctl_get32(got(0, CTL_T_AGE, NULL)) == 20);
    stop();
    /* the zones begin here: a step is as old as the first change after it, also when the set is not whole before long after that */
    start();
    feed(0, "one", 0, 1);
    feeds(1);
    for (int k = 0; k < 4; k++) {
        zone(0, 0, 1 + (unsigned)k, 100);
        turn();
        g_mono += 30 * CTL_SEC;
        for (unsigned i = 1; i < 500; i++) zone(0, i, 1 + (unsigned)k, 100);
        complete(0);
        memcpy(id[k], R->feed[0].id, 48);
        g_mono += 100 * CTL_SEC;
    }
    for (int k = 0; k < 3; k++) {                /* (the last one is the present one, and has no age) */
        since_then(0, 0, id[k]);
        CHECK(status(0) == CTL_ST_OK && memcmp(got(0, CTL_T_MANIFEST, NULL), id[k + 1], 48) == 0 && !got(0, CTL_T_LEFT, NULL) == (k == 2));
        CHECK(k == 2 ? !got(0, CTL_T_AGE, NULL) : ctl_get32(got(0, CTL_T_AGE, NULL)) == 130u * (unsigned)(2 - k));
    }
    stop();
}

/* A peer that cannot go on by changes gets the manifest that REPL_HEAD has named to it, also when there is another one since then; one that can, and everybody else, does not */
static int root_of(unsigned peer, const uint8_t id[48]) {
    obj_t x;
    const int rc = fetch(&x, peer, REPL_OBJ_ROOT, id, CHUNK);
    if (rc == CTL_OK) fetch_end(&x);
    return rc;
}
static void named(void) {
    uint8_t a[48], old[48], none[48] = { 5 };
    size_t n;
    start();
    feed(0, "one", 0, 2);
    feeds(1);
    for (unsigned i = 0; i < 20; i++) zone(0, i, 1, 1000 + i);
    complete(0);
    memcpy(a, R->feed[0].id, 48);
    const int k = krm_bucket_of(nm(3).w, nm(3).n);
    memcpy(old, R->feed[0].work->id[k], 48);
    req("one");
    with(CTL_T_MANIFEST, none, 48);
    call(0, 0, CTL_OP_REPL_HEAD);
    req("one");
    with(CTL_T_MANIFEST, a, 48);
    call(1, 1, CTL_OP_REPL_HEAD);
    CHECK(status(0) == CTL_ST_OK && status(1) == CTL_ST_OK);
    zone(0, 3, 2, 100);
    complete(0);
    CHECK(root_of(0, a) == CTL_OK && root_of(1, a) == CTL_ERR_NOT_FOUND && root_of(0, R->feed[0].id) == CTL_OK);
    for (unsigned p = 0; p < 2; p++) {
        req("one");
        with(CTL_T_BUCKETS, old, 48);
        call(p, p, CTL_OP_REPL_BUCKETS);
        turn();
        CHECK(status(p) == CTL_ST_OK && got(p, CTL_T_BUCKETS, &n) && (ctl_get32(got(p, CTL_T_BUCKETS, NULL)) > 0) == (p == 0));
    }
    /* it has it, and goes on by changes */
    req("one");
    with(CTL_T_MANIFEST, a, 48);
    call(0, 0, CTL_OP_REPL_HEAD);
    turn();
    CHECK(status(0) == CTL_ST_OK && root_of(0, a) == CTL_ERR_NOT_FOUND && !R->feed[0].kept);
    R->feed[0].peers[0].fills = 0;               /* (nothing was fetched) */
    /* the changes to the next manifest have no room in an answer: that is no way either */
    memcpy(a, R->feed[0].id, 48);
    for (unsigned i = 0; i < 1000; i++) zone(0, i, 3, 100);
    complete(0);
    uint8_t b[48];
    memcpy(b, R->feed[0].id, 48);
    req("one");
    with(CTL_T_MANIFEST, a, 48);
    call(0, 0, CTL_OP_REPL_HEAD);
    zone(0, 3, 4, 100);
    complete(0);
    since_then(1, 0, a);
    CHECK(status(1) == CTL_ST_PRECONDITION && root_of(0, b) == CTL_OK && root_of(0, a) == CTL_ERR_NOT_FOUND);
    stop();
}

/* A difference is asked for when the peer has the version that it starts from, and only then: what else a peer says that it has makes no other batch */
static const char *over(void);
static void say_diff(unsigned no, unsigned i, unsigned from, unsigned to, uint64_t size) {
    uint8_t b[300], f[48], t[48];
    const nm_t x = nm(i);
    id_of(i, from, f);
    id_of(i, to, t);
    raw(b, ctl_kcr_put_diff(b, (uint16_t)no, x.w, x.n, f, t, size));
}
static bool has_is(unsigned i, unsigned version) {
    uint8_t id[48] = { 0 };
    if (version) id_of(i, version, id);
    return memcmp(W.has, id, 48) == 0;
}
static void plan_has(unsigned c, unsigned peer, unsigned i, unsigned version, unsigned has) {
    g_plan_len = 0;
    want(i, version);
    if (has) id_of(i, has, g_plan + g_plan_len - 48);
    plan_call(c, peer, "one");
}
static void differences(void) {
    uint8_t batch[48], other[48];
    size_t len;
    two_feeds();
    zone(0, 1, 2, 5000);
    say_diff(0, 1, 1, 2, 300);
    complete(0);
    plan_has(0, 0, 1, 2, 1);
    CHECK(asked() == CTL_KCR_WANT && has_is(1, 1));
    uint8_t b[32], id[48];
    raw(b, ctl_kcr_put_begin(b, W.token, CTL_KCR_KRD1, 0));
    data(1, 300);
    end(CTL_KCR_OK, 1, 2, 300);
    turn();
    CHECK(status(0) == CTL_ST_OK);
    memcpy(batch, got(0, CTL_T_BATCH, NULL), 48);
    uint8_t *const p = content(0, REPL_OBJ_BATCH, batch, &len);
    const nm_t n1 = nm(1);
    CHECK(len == n1.n + 4 + 4 + 300 + 4 + 60u && memcmp(p + n1.n, "\1\0\0\0", 4) == 0 && ctl_get64(p + len - 56) == 300);
    id_of(1, 2, id);
    CHECK(memcmp(p + len - 48, id, 48) == 0 && got(0, CTL_T_ZONES, &len) && len == n1.n + 52u);
    free(p);
    /* who has the same gets the same one; everybody else the whole zone, and one batch, whatever they say */
    plan_has(1, 1, 1, 2, 1);
    CHECK(status(1) == CTL_ST_OK && memcmp(got(1, CTL_T_BATCH, NULL), batch, 48) == 0);
    plan_has(0, 0, 1, 2, 0);
    CHECK(asked() == CTL_KCR_WANT && has_is(1, 0));
    serve(1, 2, 5000);
    turn();
    memcpy(other, got(0, CTL_T_BATCH, NULL), 48);
    CHECK(memcmp(other, batch, 48) != 0);
    for (unsigned v = 3; v < 40; v++) {
        plan_has(0, v & 1, 1, v, v);
        CHECK(status(0) == CTL_ST_OK && memcmp(got(0, CTL_T_BATCH, NULL), other, 48) == 0);
    }
    /* it leads to another version than that of the manifest; it is taken back; the zone goes, and comes again */
    say_diff(0, 1, 1, 7, 300);
    turn();
    plan_has(0, 0, 1, 2, 1);
    CHECK(status(0) == CTL_ST_OK && memcmp(got(0, CTL_T_BATCH, NULL), other, 48) == 0);
    for (int how = 0; how < 3; how++) {
        say_diff(0, 1, 1, 2, 300);
        if (how == 0) say_diff(0, 1, 1, 2, 0);
        if (how == 1) gone(0, 1), zone(0, 1, 2, 5000);
        if (how == 2) say_diff(0, 1, 1, 2, REPL_DIFF_MAX + 1);
        complete(0);
        plan_has(0, 0, 1, 2, 1);
        if (!A[0].done) {                        /* (after it had left the feed the batches from before are not given out) */
            CHECK(asked() == CTL_KCR_WANT && has_is(1, 0));
            serve(1, 2, 5000);
            turn();
        }
        CHECK(status(0) == CTL_ST_OK && R->diff[0] && !*diff_at(R, 0, n1.w, n1.n));
    }
    /* many small differences of large zones have room in one batch; the whole zones have not */
    for (unsigned i = 1; i < 19; i++) zone(0, i, 5, REPL_ALONE), say_diff(0, i, 4, 5, 100);
    complete(0);
    for (int with_has = 0; with_has < 2; with_has++) {
        g_plan_len = 0;
        for (unsigned i = 1; i < 19; i++) {
            want(i, 5);
            if (with_has) id_of(i, 4, g_plan + g_plan_len - 48);
        }
        plan_call(0, 0, "one");
        CHECK(asked() == CTL_KCR_WANT && R->b.j && R->b.j->more == !with_has && has_is(1, with_has ? 4 : 0));
        do end(CTL_KCR_FAILED, 0, 0, 0); while (asked() == CTL_KCR_WANT);
        CHECK(status(0) == CTL_ST_OK && A[0].len == 0);
    }
    /* the server says that a zone is a difference, and nobody has asked for one */
    plan_has(0, 0, 2, 5, 0);
    CHECK(asked() == CTL_KCR_WANT);
    raw(b, ctl_kcr_put_begin(b, W.token, CTL_KCR_KRD1, 0));
    CHECK(strstr(over(), "that was not asked for"));
    two_feeds();
    say_diff(2, 1, 1, 2, 300);
    CHECK(strstr(over(), "a zone of a feed that is not there"));
    /* another definition, and the end */
    two_feeds();
    say_diff(0, 1, 1, 2, 300);
    turn();
    g_def++;
    feed(0, "one", 0, 2);
    feed(1, "two", 0, 1);
    feeds(2);
    turn();
    CHECK(!R->diff[0]);
    g_def = 1;
    stop();
}

static void trouble(void) {
    two_feeds();
    CHECK(says() == REPL_QUIET);
    /* a disk that is full for a moment, and for longer than a minute */
    CHECK(refused(1) == CTL_ST_BUSY);
    g_mono += 10 * CTL_SEC;
    CHECK(made(0, 1, 100) == CTL_ST_OK);
    g_mono += 55 * CTL_SEC;
    CHECK(refused(2) == CTL_ST_BUSY && says() == REPL_QUIET);
    g_mono += 59 * CTL_SEC;
    CHECK(refused(2) == CTL_ST_BUSY && says() == REPL_QUIET);
    g_mono += 2 * CTL_SEC;
    CHECK(says() == REPL_QUIET);                 /* (nobody has asked since) */
    t_no_write = 1;
    plan_of(0, 0, "one", 2, 1);
    CHECK(asked() == 0 && status(0) == CTL_ST_BUSY && says() == REPL_LATE_LINE);
    CHECK(strncmp(g_line, "feed 'one' cannot be given out completely for 60 s: the spool is full (0 MiB of 2 MiB, and its file system has ", 111) == 0);
    g_mono += 100 * CTL_SEC;
    CHECK(refused(2) == CTL_ST_BUSY && says() == REPL_QUIET);
    CHECK(made(0, 2, 100) == CTL_ST_OK && says() == REPL_WELL_LINE && strcmp(g_line, "feed 'one' can be given out completely again") == 0 && says() == REPL_QUIET);
    /* a zone that no batch can hold: nobody asks for it any more */
    uint8_t was[48];
    memcpy(was, R->feed[0].id, 48);
    CHECK(made(0, 5, 3000000) == CTL_ST_BUSY && unavailable(5) && memcmp(was, R->feed[0].id, 48) != 0 && says() == REPL_QUIET);
    plan_of(0, 0, "one", 5, 1);
    CHECK(status(0) == CTL_ST_OK && !got(0, CTL_T_BATCH, NULL));
    const uint64_t next = ctrl_repl_turn(R, (ctl_now_t){ g_mono, 0 });
    CHECK(next == g_mono + REPL_LATE);
    g_mono = next + 1;
    CHECK(says() == REPL_LATE_LINE && strcmp(g_line, "feed 'one' cannot be given out completely for 60 s: zone 'z0005.test.' is larger than the limit of 1 MiB, packed.  Peers keep what they have") == 0);
    CHECK(says() == REPL_QUIET && ctrl_repl_turn(R, (ctl_now_t){ g_mono, 0 }) == UINT64_MAX);
    /* another one: that is another reason.  The disk too, and that comes first */
    CHECK(made(0, 6, 3000000) == CTL_ST_BUSY && refused(7) == CTL_ST_BUSY);
    g_mono += 61 * CTL_SEC;
    CHECK(refused(7) == CTL_ST_BUSY && says() == REPL_LATE_LINE && strstr(g_line, "the spool is full") && says() == REPL_LATE_LINE && strstr(g_line, "MiB, packed (and 1 more).") && says() == REPL_QUIET);
    CHECK(made(0, 7, 100) == CTL_ST_OK && says() == REPL_QUIET);
    /* other versions of them */
    zone(0, 5, 2, 100);
    complete(0);
    CHECK(!unavailable(5) && unavailable(6) && says() == REPL_QUIET);
    gone(0, 6);
    complete(0);
    CHECK(says() == REPL_WELL_LINE && says() == REPL_QUIET);
    /* the zone is too large, and there is no memory to note that */
    plan_of(0, 0, "one", 8, 1);
    CHECK(asked() == CTL_KCR_WANT);
    begin();
    data(8, 3000000);
    CHECK(asked() == CTL_KCR_CANCEL);
    t_no_memory = 1;
    end(CTL_KCR_OK, 8, 1, 3000000);
    CHECK(strcmp(over(), "no memory") == 0);
    t_no_memory = 0;
    /* the feed has gone while its zone was made */
    two_feeds();
    plan_of(0, 0, "two", 8, 1);
    CHECK(asked() == CTL_KCR_WANT);
    begin();
    data(8, 3000000);
    CHECK(asked() == CTL_KCR_CANCEL);
    feed(0, "one", 0, 2);
    feeds(1);
    end(CTL_KCR_OK, 8, 1, 3000000);
    turn();
    CHECK(status(0) == CTL_ST_NOT_FOUND && R->feed[0].nlarge == 0);
    stop();
    /* names with every kind of octet */
    char t[1024];
    name_text((const uint8_t *)"\0", t);
    CHECK(strcmp(t, ".") == 0);
    name_text((const uint8_t *)"\4a.\1-\2_9", t);
    CHECK(strcmp(t, "a\\046\\001-._9.") == 0);
}

/* REPL_BUCKETS for the ids at g_plan; the n-th entry of the answer: its length, and where it is */
static void buckets_call(unsigned c, unsigned peer, const char *f, size_t len) {
    req(f);
    with(CTL_T_BUCKETS, g_plan, len);
    call(c, peer, CTL_OP_REPL_BUCKETS);
}
static uint32_t entry(unsigned c, unsigned k, const uint8_t **p) {
    size_t n, at = 0;
    const uint8_t *const a = got(c, CTL_T_BUCKETS, &n);
    CHECK(a);
    for (;; k--) {
        if (at == n) return UINT32_MAX;          /* there is none */
        CHECK(n - at >= 4 && ctl_get32(a + at) <= n - at - 4);
        *p = a + at + 4;
        if (!k) return ctl_get32(a + at);
        at += 4 + ctl_get32(a + at);
    }
}
static unsigned ids(unsigned no, unsigned most) {      /* the first buckets of the feed */
    unsigned n = 0;
    for (unsigned k = 0; k < KRM_BUCKETS && n < most; k++) if (krm_root_has(R->feed[no].work, k)) memcpy(g_plan + 48 * n++, R->feed[no].work->id[k], 48);
    return n;
}
static void many_buckets(void) {
    uint8_t id[48];
    const uint8_t *p;
    two_feeds();
    zone(1, 30, 1, 5);                           /* only in the second one, which p1 does not have */
    complete(1);
    /* no list, one that is too long, and octets behind the last id; a feed that the peer does not have */
    req("one");
    call(0, 0, CTL_OP_REPL_BUCKETS);
    CHECK(status(0) == CTL_ST_BAD_REQUEST);
    for (unsigned k = 0; k < 129; k++) memset(g_plan + 48 * k, (int)k, 48);
    static const size_t BAD[] = { 0, 1, 47, 49, 129 * 48 };
    for (unsigned i = 0; i < 5; i++) {
        buckets_call(0, 0, "one", BAD[i]);
        CHECK(status(0) == CTL_ST_BAD_REQUEST);
    }
    memcpy(g_plan + 127 * 48, g_plan + 48, 48);  /* one of them twice */
    buckets_call(0, 0, "one", 128 * 48);
    CHECK(status(0) == CTL_ST_BAD_REQUEST);
    buckets_call(1, 1, "two", 48);
    buckets_call(2, 2, "one", 48);
    CHECK(status(1) == CTL_ST_NOT_FOUND && status(2) == CTL_ST_NOT_FOUND);
    /* what is there, in the order of the question; an id that nobody has, and a bucket of another feed that the peer may not have: the same answer */
    const unsigned n = ids(1, 64);
    for (unsigned k = 0; k < n; k++) {
        uint32_t l;
        int rc;
        if (feed_bucket(&R->feed[0], "p0", g_plan + 48 * k, &l, &rc)) continue;
        memcpy(id, g_plan + 48 * k, 48);
        k = n;
    }
    const unsigned m = ids(0, 64);
    CHECK(m > 5);
    memcpy(g_plan + 48, id, 48);
    memset(g_plan + 96, 7, 48);
    buckets_call(1, 1, "one", m * 48);
    turn();
    CHECK(status(1) == CTL_ST_OK);
    for (unsigned k = 0; k < m; k++) {
        const uint32_t l = entry(1, k, &p);
        CHECK(k == 1 || k == 2 ? l == 0 : l > 0 && krm_bucket_id(p, l, id) && memcmp(id, g_plan + 48 * k, 48) == 0);
    }
    CHECK(entry(1, m, &p) == UINT32_MAX);
    /* a peer has two at a time, and one is answered in a turn; one that nobody waits for any more */
    (void)ids(0, 64);
    for (unsigned c = 0; c < 4; c++) buckets_call(c, c == 3 ? 0 : 1, "one", 48);
    CHECK(!A[0].done && !A[1].done && status(2) == CTL_ST_BUSY && !A[3].done);
    (void)ctrl_repl_turn(R, (ctl_now_t){ g_mono, 0 });
    CHECK(status(0) == CTL_ST_OK && !A[1].done && !A[3].done);
    P->rpc.call[1].answered = true;
    (void)ctrl_repl_turn(R, (ctl_now_t){ g_mono, 0 });
    CHECK(status(1) == CTL_ST_TIMEOUT && status(3) == CTL_ST_OK);
    /* the feed goes meanwhile; there is no memory; the end comes with one that waits */
    buckets_call(0, 1, "one", 48);
    feed(0, "one", 0, 1);
    feed(1, "two", 0, 1);
    feeds(2);
    turn();
    CHECK(status(0) == CTL_ST_NOT_FOUND);
    zone(0, 3, 1, 1003);                         /* (a feed with other peers is another feed; this one has its list again) */
    complete(0);
    (void)ids(0, 1);
    t_no_memory = 1;
    buckets_call(0, 0, "one", 48);
    CHECK(status(0) == CTL_ST_BUSY && t_no_memory == 0);
    buckets_call(0, 0, "one", 48);
    CHECK(!A[0].done);
    stop();
}

/* A feed with so many zones that its buckets are in files: they are counted in the spool, batches go for them, and they go with the feed */
static void many(void) {
    size_t n;
    two_feeds();
    CHECK(made(0, 1, 100) == CTL_ST_OK && files() == 1);
    t_bavail = 0;                                /* no room: everything stays in memory, and the batch goes */
    for (unsigned i = 0; i < 6000; i++) zone(0, i, 2, 1000 + i);
    complete(0);
    CHECK(files() == 0 && R->tables.octets == 0 && R->feed[0].held > FEED_MEM);
    t_bavail = -1;
    for (unsigned i = 0; i < 6000; i++) zone(0, i, 1, 1000 + i);
    complete(0);
    CHECK(files() > 100 && R->tables.octets > 100000 && R->feed[0].held <= FEED_MEM);
    for (unsigned k = 0; k < KRM_BUCKETS; k += 100) {
        krm_bucket_t b;
        const char *why;
        uint8_t *const p = content(1, REPL_OBJ_BUCKET, R->feed[0].work->id[k], &n);
        CHECK(krm_bucket_open(&b, k, p, n, &why));
        free(p);
    }
    g_plan_len = 0;
    for (unsigned i = 0; i < 500; i++) want(i * 10, 1);
    plan_call(0, 0, "one");
    CHECK(asked() == CTL_KCR_WANT);
    for (unsigned i = 0; i < 500; i++) {
        serve(i * 10, 1, 10);
        CHECK(asked() == (i < 499 ? CTL_KCR_WANT : 0));
    }
    CHECK(status(0) == CTL_ST_OK && got(0, CTL_T_ZONES, &n) && n == 500 * (12u + 52));
    /* a plan is read a piece at a time, also one with zones that are not there; two peers take turns; and while a manifest is made it waits */
    unsigned turns = 0;
    g_plan_len = 0;
    for (unsigned i = 0; i < 500; i++) want(7000 + i, 1);
    for (unsigned p = 0; p < 2; p++) {
        g_opens = 0;
        plan_call(p, p, "one");
        CHECK(!A[p].done && g_opens < 200);
    }
    for (; turns < 1000 && !A[0].done; turns++) {
        g_opens = 0;
        (void)ctrl_repl_turn(R, (ctl_now_t){ g_mono, 0 });
        CHECK(g_opens < 200);
    }
    CHECK(status(0) == CTL_ST_OK && A[0].len == 0 && turns > 2);
    turn();
    CHECK(status(1) == CTL_ST_OK && A[1].len == 0);
    /* buckets from files: as many as there is room for, and never more than that in a turn */
    const uint8_t *p;
    unsigned nb = ids(0, 128), have = 0;
    uint8_t id[48];
    CHECK(nb == 128);
    g_opens = 0;
    buckets_call(1, 1, "one", 128 * 48);
    CHECK(!A[1].done && g_opens == 0);
    (void)ctrl_repl_turn(R, (ctl_now_t){ g_mono, 0 });
    CHECK(status(1) == CTL_ST_OK && A[1].len <= CTL_RPC_REQ_MAX - CTL_ENV_LEN && g_opens <= 130);
    for (uint32_t l; (l = entry(1, have, &p)) != UINT32_MAX; have++) CHECK(krm_bucket_id(p, l, id) && memcmp(id, g_plan + 48 * have, 48) == 0);
    CHECK(have > 20 && (have == 128 || A[1].len > CTL_RPC_REQ_MAX - 5000));
    R->feed[0].cached = 0;
    t_no_open = 1;                               /* no descriptor for a moment: later */
    buckets_call(1, 1, "one", 128 * 48);
    turn();
    CHECK(status(1) == CTL_ST_BUSY && t_no_open == 0);
    zone(0, 4003, 1, 1000 + 4003);
    turn();
    R->feed[0].cached = 0;
    t_no_open = 1;
    complete(0);
    CHECK(R->feed[0].making && t_no_open == 0);
    (void)ids(0, 1);
    buckets_call(1, 1, "one", 48);
    g_plan_len = 0;
    for (unsigned i = 0; i < 500; i++) want(7000 + i, 1);
    plan_call(0, 0, "one");
    turn();
    CHECK(R->feed[0].making && !A[0].done && status(1) == CTL_ST_BUSY);
    g_mono += REPL_AGAIN;
    turn();
    CHECK(!R->feed[0].making && status(0) == CTL_ST_OK && A[0].len == 0);
    /* no descriptor is left for a moment: a plan and an object hear "later", and never that the zones are gone; a manifest is gone on with a little later, and nothing of the set is lost */
    obj_t x;
    uint8_t was[48];
    t_no_open = 1;
    plan_of(0, 0, "one", 4001, 1);
    CHECK(status(0) == CTL_ST_BUSY && t_no_open == 0);
    R->feed[0].cached = 0;
    t_no_open = 1;
    CHECK(fetch(&x, 1, REPL_OBJ_BUCKET, R->feed[0].work->id[krm_bucket_of(nm(4001).w, nm(4001).n)], CHUNK) == CTL_ERR_BUSY && t_no_open == 0);
    memcpy(was, R->feed[0].id, 48);
    zone(0, 4001, 2, 100);
    turn();
    R->feed[0].cached = 0;
    t_no_open = 1;
    complete(0);
    CHECK(R->feed[0].making && t_no_open == 0 && memcmp(was, R->feed[0].id, 48) == 0 && ctrl_repl_turn(R, (ctl_now_t){ g_mono, 0 }) == g_mono + REPL_AGAIN);
    g_mono += REPL_AGAIN;
    turn();
    krm_entry_t e;
    CHECK(!R->feed[0].making && memcmp(was, R->feed[0].id, 48) != 0 && feed_find(&R->feed[0], nm(4001).w, nm(4001).n, &e) == 1 && e.serial == 2);
    /* an age that has waited because a manifest was being made counts from the moment when that began, and not from when it is read; the next one from now again */
    uint8_t fr[32];
    zone(0, 3990, 2, 5000);
    turn();
    R->feed[0].cached = 0;
    t_no_open = 1;
    complete(0);
    CHECK(R->feed[0].making && t_no_open == 0);
    raw(fr, ctl_kcr_put_age(fr, 0, 5));
    for (int i = 0; i < 30; i++) {
        t_no_open = 1;
        ctrl_repl_read(R);
        (void)ctrl_repl_turn(R, (ctl_now_t){ g_mono, 0 });
        CHECK(R->feed[0].making);
        g_mono += REPL_AGAIN;
    }
    t_no_open = 0;
    look(0);
    CHECK(H.there && H.age >= 5 + 30 * REPL_AGAIN / CTL_SEC && H.age <= 6 + 30 * REPL_AGAIN / CTL_SEC);
    say_age(0, 5);
    look(0);
    CHECK(H.age == 5);
    /* transfers leave some for the server itself */
    plan_of(0, 0, "one", 4002, 1);
    CHECK(asked() == CTL_KCR_WANT);
    serve(4002, 1, 10);
    turn();
    uint8_t batch[48];
    memcpy(batch, got(0, CTL_T_BATCH, NULL), 48);
    const int most = R->fd_max;
    struct rlimit fds;
    CHECK(getrlimit(RLIMIT_NOFILE, &fds) == 0 && (fds.rlim_cur >= INT_MAX || most == (int)fds.rlim_cur - REPL_FDS));
    const int next = dup(0);
    close(next);
    R->fd_max = next;
    CHECK(fetch(&x, 0, REPL_OBJ_BATCH, batch, CHUNK) == CTL_ERR_BUSY && dup(0) == next);
    close(next);
    R->fd_max = next + 1;
    CHECK(fetch(&x, 0, REPL_OBJ_BATCH, batch, CHUNK) == CTL_OK);
    fetch_end(&x);
    R->fd_max = most;
    feed(0, "two", 0, 1);
    feeds(1);
    turn();
    CHECK(R->tables.octets == 0 && files() == 0);
    stop();
}

/* A feed with more zones than a bucket holds: this one has no manifest, and says why; the other one goes on.  With fewer zones it is there again */
#define LONG 3400                                /* zones with 316 octets each in one bucket of 1 MiB */
static void too_many(void) {
    static uint8_t w[LONG][256];
    uint8_t b[CTL_KCR_WANT_MAX], id[48], old[48], two[48];
    unsigned n = 0;
    two_feeds();
    memcpy(old, R->feed[0].id, 48);
    memcpy(two, R->feed[1].id, 48);
    for (uint64_t i = 0; n < LONG; i++) {        /* names of 255 octets, all of bucket 5 */
        uint8_t *const p = w[n];
        memset(p, 'a', 255);
        p[0] = p[64] = p[128] = 63;
        p[192] = 61;
        p[254] = 0;
        for (int k = 0; k < 8; k++) p[1 + k] = (uint8_t)('a' + (i >> (4 * k) & 15));
        n += krm_bucket_of(p, 255) == 5;
    }
    memset(id, 7, sizeof(id));
#define SAY(from, to, is) for (unsigned i = from; i < to; i++) raw(b, is ? ctl_kcr_put_zone(b, 0, w[i], 255, 1, 1000, id) : ctl_kcr_put_gone(b, 0, w[i], 255))
    SAY(0, LONG, true);
    complete(0);
    const char *why;
    CHECK(!ctrl_repl_over(R, &why) && R->feed[0].unfit && !R->feed[0].have && !R->feed[0].making && says() == REPL_QUIET);
    req("one");
    call(0, 0, CTL_OP_REPL_HEAD);
    CHECK(status(0) == CTL_ST_OK && A[0].len == 0);
    with(CTL_T_MANIFEST, old, 48);
    call(0, 0, CTL_OP_REPL_CHANGES);
    CHECK(status(0) == CTL_ST_PRECONDITION);
    zone(1, 3, 2, 1000);
    complete(1);
    CHECK(R->feed[1].have && memcmp(R->feed[1].id, two, 48) != 0);
    CHECK(ctrl_repl_turn(R, (ctl_now_t){ g_mono, 0 }) == g_mono + REPL_LATE);
    g_mono += REPL_LATE + 1;
    CHECK(says() == REPL_LATE_LINE && strstr(g_line, "feed 'one' cannot be given out completely for 60 s: it has more zones than a manifest can hold") && says() == REPL_QUIET);
    /* the next set is still too large, and nothing is said twice; then it is not */
    SAY(0, 1, false);
    complete(0);
    CHECK(R->feed[0].unfit && says() == REPL_QUIET);
    SAY(1, 200, false);
    complete(0);
    CHECK(!R->feed[0].unfit && R->feed[0].have && says() == REPL_WELL_LINE && says() == REPL_QUIET);
    krm_entry_t e;
    CHECK(feed_find(&R->feed[0], w[199], 255, &e) == 0 && feed_find(&R->feed[0], w[200], 255, &e) == 1 && feed_find(&R->feed[0], nm(3).w, nm(3).n, &e) == 1);
    req("one");
    with(CTL_T_MANIFEST, old, 48);
    call(0, 0, CTL_OP_REPL_CHANGES);             /* (what has changed since then is not known) */
    CHECK(status(0) == CTL_ST_PRECONDITION);
#undef SAY
    stop();
}

/* What the server can do wrong, and that it ends */
/* --- how old the zones are ------------------------------------------------------------------------------------------------------------------------------------------- */
static void say_age(unsigned no, uint32_t age) {
    uint8_t b[32];
    raw(b, ctl_kcr_put_age(b, (uint16_t)no, age));
    turn();
}
static void old(unsigned no, unsigned i, uint32_t age) {
    uint8_t b[100];
    const nm_t x = nm(i);
    raw(b, ctl_kcr_put_old(b, (uint16_t)no, x.w, x.n, age));
}
static void look(unsigned peer) {                /* what REPL_HEAD says of "one" now */
    const uint8_t *p;
    turn();
    req("one");
    call(7, peer, CTL_OP_REPL_HEAD);
    CHECK(status(7) == CTL_ST_OK);
    H.there = got(7, CTL_T_MANIFEST, NULL) != NULL;
    p = got(7, CTL_T_AGE, NULL);
    H.aged = p != NULL;
    H.age = p ? ctl_get32(p) : 0;
    p = got(7, CTL_T_TIMES, NULL);
    H.times = p ? ctl_get64(p) : 0;
    CHECK(H.there || A[7].len == 0);
}
static uint16_t list(uint64_t number, const uint8_t *cursor, size_t n, ages_t *into) {        /* a page of REPL_EXPIRE; the cursor for the next one is in A[6] */
    uint8_t b[8];
    size_t l;
    ctl_put64(b, number);
    req("one");
    if (number) with(CTL_T_TIMES, b, 8);
    if (cursor) with(CTL_T_CURSOR, cursor, n);
    call(6, 0, CTL_OP_REPL_EXPIRE);
    if (status(6) != CTL_ST_OK) return status(6);
    const uint8_t *const p = got(6, CTL_T_ENTRIES, &l);
    CHECK(A[6].len <= CTL_RPC_REQ_MAX - CTL_ENV_LEN && ctl_get64(got(6, CTL_T_TIMES, NULL)) == number && p && ages_read(into, p, l, 0) == 1);
    return CTL_ST_OK;
}
/* the age of zone i in the list with this number; -1: it is not there */
static int64_t age_of(uint64_t number, unsigned i) {
    ages_t a = { .n = 0 };
    ctl_when_t w;
    const nm_t x = nm(i);
    CHECK(list(number, NULL, 0, &a) == CTL_ST_OK && !got(6, CTL_T_CURSOR, NULL));
    const int64_t r = ages_find(&a, x.w, x.n, &w) ? (int64_t)ctl_age(0, w) : -1;
    ages_free(&a);
    return r;
}
/* karidns-ctrl gets no CPU, and what the server says of ages waits in the pipe meanwhile: nothing gets younger by that.  A feed, a zone that is older, the version of a zone that is given, and until when there was
 * a manifest */
static void stands(void) {
    uint8_t first[48];
    const nm_t n1 = nm(1);
    start();
    feed(0, "one", 0, 1);
    feeds(1);
    for (unsigned i = 0; i < 500; i++) zone(0, i, 1, 100);
    say_age(0, 5);
    complete(0);
    memcpy(first, R->feed[0].id, 48);
    g_mono += 70 * CTL_SEC;
    turn();
    g_stands = true;
    old(0, 2, 100);
    uint8_t b[64];
    raw(b, ctl_kcr_put_age(b, 0, 1));
    g_mono += 40 * CTL_SEC;
    look(0);
    CHECK(H.age == 41 && age_of(H.times, 2) == 140);
    raw(b, ctl_kcr_put_age_at(b, 0, (int64_t)(g_mono / 1000), (int64_t)(g_mono / 1000) - 300));      /* (with its mark nothing is lost: 40.3 s, and not 1 and 40) */
    g_mono += 40 * CTL_SEC + 700 * CTL_MSEC;
    look(0);
    CHECK(H.age == 41);
    raw(b, ctl_kcr_put_age_at(b, 0, (int64_t)(g_mono / 1000), (int64_t)(g_mono / 1000)));            /* (just now, and still never 0) */
    look(0);
    CHECK(H.aged && H.age == 1);
    g_stands = false;
    plan_of(0, 0, "one", 1, 1);
    CHECK(asked() == CTL_KCR_WANT);
    turn();
    g_stands = true;
    g_begin = 7;
    begin();
    g_mono += 40 * CTL_SEC;
    data(1, 100);
    end(CTL_KCR_OK, 1, 1, 100);
    turn();
    CHECK(status(0) == CTL_ST_OK && ctl_get32(got(0, CTL_T_ZONES, NULL) + n1.n + 48) == 47);
    g_stands = false;
    g_begin = 0;
    stop();
    /* the server has written all that before this process has read its keys and its spool: 20 s here */
    g_mono += 100 * CTL_SEC;
    open_repl();
    ctrl_repl_began(R, g_mono);
    g_stands = true;
    raw(b, ctl_kcr_put_hello(b));
    feed(0, "one", 0, 1);
    feeds(1);
    zone(0, 1, 1, 100);
    zone(0, 2, 1, 100);
    old(0, 2, 100);
    raw(b, ctl_kcr_put_age(b, 0, 3));
    g_mono += 20 * CTL_SEC;
    CHECK(asked() == CTL_KCR_HELLO);
    complete(0);
    look(0);
    CHECK(H.age == 23 && age_of(H.times, 2) == 120);
    g_stands = false;
    /* where the zones begin: two manifests, and it stood still when the first change after the first one was said */
    feed(0, "two", 0, 1);
    feeds(1);
    for (unsigned i = 0; i < 500; i++) zone(0, i, 1, 100);
    complete(0);
    memcpy(first, R->feed[0].id, 48);
    for (unsigned v = 2; v < 4; v++) {
        turn();
        g_stands = v == 3;
        zone(0, 0, v, 100);
        if (v == 3) g_mono += 40 * CTL_SEC;
        turn();
        g_stands = false;
        for (unsigned i = 1; i < 500; i++) zone(0, i, v, 100);
        complete(0);
    }
    req("two");
    with(CTL_T_MANIFEST, first, 48);
    call(0, 0, CTL_OP_REPL_CHANGES);
    CHECK(status(0) == CTL_ST_OK && got(0, CTL_T_LEFT, NULL) && ctl_get32(got(0, CTL_T_AGE, NULL)) == 40);
    stop();
}
static void ages(void) {
    uint8_t ms[4], none[48] = { 0 };
    ages_t a = { .n = 0 };
    two_feeds();
    look(0);
    CHECK(H.there && !H.aged && !H.times);
    say_age(0, 0);
    g_mono += 100 * CTL_SEC;
    look(0);
    CHECK(H.there && !H.aged);                   /* the zones begin here: that does not get old */
    say_age(0, 5);
    look(0);
    CHECK(H.there && H.age == 5);
    g_mono += 10 * CTL_SEC + CTL_SEC / 2;
    look(0);
    CHECK(H.age == 16);
    say_age(0, CTL_AGE_MAX);
    g_mono += 10 * CTL_SEC;
    look(0);
    CHECK(H.there && H.age == CTL_AGE_MAX);
    /* nobody knows it: nothing is given out, and who waits hears of the manifest when it is known again */
    say_age(0, CTL_AGE_NONE);
    look(0);
    CHECK(!H.there);
    req("one");
    with(CTL_T_MANIFEST, none, 48);
    call(0, 0, CTL_OP_REPL_CHANGES);
    CHECK(status(0) == CTL_ST_PRECONDITION);
    buckets_call(0, 0, "one", 48);
    turn();
    CHECK(status(0) == CTL_ST_NOT_FOUND);
    obj_t o;
    CHECK(fetch(&o, 1, REPL_OBJ_ROOT, R->feed[0].id, CHUNK) == CTL_ERR_NOT_FOUND);           /* (p0 has the other feed, which has the same manifest) */
    ctl_put32(ms, 30000);
    req("one");
    with(CTL_T_WAIT, ms, 4);
    call(0, 0, CTL_OP_REPL_HEAD);
    CHECK(!A[0].done);
    say_age(0, 1);
    CHECK(status(0) == CTL_ST_OK && got(0, CTL_T_MANIFEST, NULL) && ctl_get32(got(0, CTL_T_AGE, NULL)) == 1);
    /* the age of a set that is not whole yet is that of the next manifest */
    zone(0, 1, 2, 1000);
    say_age(0, 500);
    look(0);
    CHECK(H.age == 1);
    complete(0);
    look(0);
    CHECK(H.age == 500);
    say_age(0, 7);
    look(1);
    CHECK(H.age == 7 && !H.times);               /* (the other feed has its own) */
    CHECK(!R->age[1].now.aged);
    /* a zone that is older: a list, at once; the next one a minute later */
    CHECK(list(0, NULL, 0, &a) == CTL_ST_BAD_REQUEST && list(1, NULL, 0, &a) == CTL_ST_PRECONDITION);
    old(0, 3, 50);
    look(0);
    const uint64_t first = H.times;
    CHECK(first && H.age == 7 && age_of(first, 3) == 50 && age_of(first, 4) == -1);
    g_mono += 10 * CTL_SEC;
    old(0, 4, 90);
    old(0, 3, 70);
    say_age(0, 1);                               /* (the feed is confirmed again, but for these two: not before it is known which they are) */
    look(0);
    CHECK(H.age == 17 && H.times == first && age_of(first, 3) == 60 && ctrl_repl_turn(R, (ctl_now_t){ g_mono, 0 }) == g_mono + 50 * CTL_SEC);
    g_mono += 50 * CTL_SEC;
    look(0);
    CHECK(H.age == 51 && H.times == first + 1 && age_of(first + 1, 3) == 120 && age_of(first + 1, 4) == 140 && age_of(first, 3) == 110 && age_of(first, 4) == -1);
    /* with a manifest at once: a zone that comes with its age, one that goes, one without data */
    zone(0, 5, 2, 1000);
    old(0, 5, 33);
    gone(0, 3);
    look(0);
    CHECK(H.times == first + 1);
    complete(0);
    look(0);
    CHECK(H.times == first + 2 && age_of(H.times, 5) == 33 && age_of(H.times, 3) == -1 && age_of(H.times, 4) == 140);
    zone(0, 4, 0, 0);
    complete(0);
    look(0);
    CHECK(H.times == first + 3 && age_of(H.times, 4) == -1 && age_of(first, 3) == 110);
    old(0, 5, CTL_AGE_NONE);
    old(0, 6, 1);
    old(0, 6, CTL_AGE_NONE);
    say_age(0, CTL_AGE_NONE);                    /* that nobody knows it any more waits for nothing */
    look(0);
    CHECK(!H.there);
    say_age(0, 1);
    look(0);
    CHECK(!H.there);                             /* (the older zones in front of it come with the next list) */
    g_mono += 30 * CTL_SEC;
    look(0);
    CHECK(!H.there && list(first + 1, NULL, 0, &a) == CTL_ST_PRECONDITION);
    g_mono += 30 * CTL_SEC;
    look(0);
    CHECK(H.there && H.age == 61);
    CHECK(!H.times && list(first, NULL, 0, &a) == CTL_ST_PRECONDITION && list(first + 3, NULL, 0, &a) == CTL_ST_OK);
    ages_free(&a);
    old(0, 5, 10);
    look(0);
    const uint64_t sixth = H.times;
    CHECK(!sixth);
    g_mono += 59 * CTL_SEC;
    look(0);
    CHECK(list(first + 3, NULL, 0, &a) == CTL_ST_OK);              /* 60 s from the last page of it */
    ages_free(&a);
    g_mono += 59 * CTL_SEC;
    look(0);
    CHECK(H.times == first + 4 && list(first + 3, NULL, 0, &a) == CTL_ST_OK);
    ages_free(&a);
    g_mono += 61 * CTL_SEC;
    look(0);
    CHECK(list(first + 3, NULL, 0, &a) == CTL_ST_PRECONDITION && !R->age[0].old);
    /* cursors: one behind the end, a name that is none; a peer without the feed */
    const nm_t z = nm(9999);
    CHECK(list(first + 4, z.w, z.n, &a) == CTL_ST_OK && a.n == 0 && !got(6, CTL_T_CURSOR, NULL) && list(first + 4, z.w, z.n - 1u, &a) == CTL_ST_BAD_REQUEST);
    call(5, 2, CTL_OP_REPL_EXPIRE);
    CHECK(status(5) == CTL_ST_NOT_FOUND);
    /* a list of many pages, while newer ones come */
    for (unsigned i = 0; i < 9000; i++) zone(0, i, 3, 1000), old(0, i, 1000 + i);
    complete(0);
    look(0);
    const uint64_t large = H.times;
    unsigned pages = 0;
    uint8_t at[64];
    size_t n = 0;
    do {
        CHECK(list(large, pages ? at : NULL, n, &a) == CTL_ST_OK);
        n = 0;
        const uint8_t *const c = got(6, CTL_T_CURSOR, &n);
        if (c) memcpy(at, c, n);
        for (int s = 0; s < 40; s++) {           /* a manifest and a list every second, on a slow way to the peer */
            zone(0, 17, 4 + (unsigned)s, 1000);
            old(0, 17, 5);
            complete(0);
            g_mono += CTL_SEC;
            look(0);
        }
        CHECK(H.times == large + 40 * (pages + 1));
        pages++;
    } while (n);
    CHECK(pages > 2 && a.n == 9000);
    ages_free(&a);
    /* lists that have nothing in common take much more room: the ones go that nobody reads */
    const uint64_t read = H.times;
    for (unsigned k = 0; k < 8; k++) {
        for (unsigned i = 0; i < 9000; i++) old(0, i, 1 + 3 * k);
        zone(0, 17, 100 + k, 1000);
        complete(0);
        g_mono += CTL_SEC;
        CHECK(list(read, NULL, 0, &a) == CTL_ST_OK);
        ages_free(&a);
    }
    look(0);
    CHECK(H.times == read + 8 && list(read + 1, NULL, 0, &a) == CTL_ST_PRECONDITION && list(read + 7, NULL, 0, &a) == CTL_ST_OK);
    ages_free(&a);
    /* a set comes while a list is made of what was said before it: the list of its manifest has all of it */
    for (int k = 0; k < 3; k++) {                /* (k: so many slices of it are made) */
        ctl_when_t w = 0;
        const nm_t x = nm(20);
        g_mono += 61 * CTL_SEC;
        turn();
        g_mono += 61 * CTL_SEC;
        for (unsigned i = 0; i < 300; i++) old(0, i, 3000 + i + (unsigned)k * 10000);
        for (int c = 0; c <= k; c++) {
            ctrl_repl_read(R);
            (void)ctrl_repl_turn(R, (ctl_now_t){ g_mono, 0 });
        }
        CHECK(R->age[0].working && R->age[0].cut == 300 - 50u * (unsigned)(k + 1));
        zone(0, 20, 300 + (unsigned)k, 1000);
        old(0, 20, 77);
        uint8_t b[32];
        raw(b, ctl_kcr_put_age(b, 0, 5));        /* (without a turn) */
        complete(0);
        CHECK(!R->age[0].working && ages_find(&R->age[0].zones, x.w, x.n, &w) && w == ctl_when(ages_ms(g_mono), 77) && R->age[0].now.when == ctl_when(ages_ms(g_mono), 5));
    }
    /* another definition is another feed */
    g_def++;
    feed(0, "one", 0, 2);
    feed(1, "two", 0, 1);
    feeds(2);
    zone(0, 1, 1, 10);
    complete(0);
    look(0);
    CHECK(H.there && !H.aged && !H.times && list(large, NULL, 0, &a) == CTL_ST_PRECONDITION);
    g_def = 1;
    stop();
    /* the next karidns-ctrl begins with other numbers */
    two_feeds();
    old(0, 1, 5);
    look(0);
    CHECK(H.times && (H.times < first || H.times > large + 1000));
    stop();
    /* they are of a feed that is there */
    two_feeds();
    say_age(2, 5);
    CHECK(strstr(over(), "the age of a feed that is not there"));
    two_feeds();
    old(2, 1, 5);
    CHECK(strstr(over(), "a zone of a feed that is not there"));
}

static const char *over(void) {
    const char *why = "it goes on";
    turn();
    if (!ctrl_repl_over(R, &why)) return "it goes on";
    CHECK(ctrl_repl_turn(R, (ctl_now_t){ g_mono, 0 }) == UINT64_MAX);
    ctrl_repl_read(R);
    stop();
    return why ? why : "ended";
}
static void wrong(void) {
    uint8_t b[400];
    two_feeds();
    memset(b, 'x', 40);
    raw(b, 40);
    CHECK(strstr(over(), "no frame"));
    open_repl();
    CHECK(asked() == CTL_KCR_HELLO);
    size_t n = ctl_kcr_put_hello(b);
    b[13] = 9;
    raw(b, n);
    CHECK(strstr(over(), "another version"));
    two_feeds();
    feed(1, "x", 0, 1);
    CHECK(strstr(over(), "out of order"));
    two_feeds();
    feed(0, "x", 0, 1);
    feeds(2);
    CHECK(strstr(over(), "not whole"));
    two_feeds();
    zone(2, 1, 1, 1);
    CHECK(strstr(over(), "a zone of a feed that is not there"));
    two_feeds();
    complete(2);
    CHECK(strstr(over(), "a feed that is not there"));
    static const char *const no = "that was not asked for";
    for (int i = 0; i < 6; i++) {
        two_feeds();
        W.token = 77;
        if (i == 0) begin();
        if (i > 0) plan_of(0, 0, "one", 1, 1);
        if (i > 0) CHECK(asked() == CTL_KCR_WANT);
        if (i == 1) data(1, 10);                 /* before BEGIN */
        if (i == 2) end(CTL_KCR_OK, 1, 1, 1);
        if (i == 3) begin(), begin();
        if (i == 4) W.token++, begin();
        if (i == 5) end(CTL_KCR_NOT_THERE, 0, 0, 0), end(CTL_KCR_NOT_THERE, 0, 0, 0);
        CHECK(strstr(over(), no));
    }
    two_feeds();
    close(g_to);
    g_to = open("/dev/null", O_RDONLY);
    CHECK(strcmp(over(), "ended") == 0);
    two_feeds();                                 /* it does not read any more; its end is closed */
    fcntl(R->out, F_SETFL, O_NONBLOCK);
    while (write(R->out, b, sizeof(b)) > 0) { }
    while (write(R->out, b, 1) > 0) { }
    plan_of(0, 0, "one", 1, 1);
    CHECK(strstr(over(), "does not read"));
    two_feeds();
    close(g_from);
    g_from = open("/dev/null", O_RDONLY);
    plan_of(0, 0, "one", 1, 1);
    CHECK(strcmp(over(), "ended") == 0);
}

/* The n-th allocation fails, for every n: a batch is refused or right, and the connection ends or goes on; nothing else happens */
static void memory(void) {
    unsigned ends = 0, busy = 0, right = 0;
    for (int n = 1; n < 40; n++) {
        const char *why;
        size_t len;
        two_feeds();
        t_no_memory = n;
        feed(0, "one", 0, 2);
        feed(1, "new", 0, 1);
        feeds(2);
        zone(0, 1, 2, 100);
        zone(1, 1, 2, 100);
        old(0, 2, 5);
        say_diff(0, 1, 1, 2, 50);
        complete(0);
        complete(1);
        if (ctrl_repl_over(R, &why)) {
            CHECK(strstr(why, "no memory") || strstr(why, "there is no memory"));
            ends++;
        } else {
            plan_of(0, 0, "one", 1, 2);
            if (!A[0].done && asked() == CTL_KCR_WANT) serve(1, 2, 100);
            turn();
            CHECK(A[0].done && (status(0) == CTL_ST_OK || status(0) == CTL_ST_BUSY || status(0) == CTL_ST_FAILED));
            if (status(0) == CTL_ST_OK) {
                right++;
                t_no_memory = 0;
                free(content(0, REPL_OBJ_BATCH, got(0, CTL_T_BATCH, NULL), &len));
            } else {
                busy++;
            }
        }
        t_no_memory = 0;
        stop();
    }
    printf("    (%u ended, %u refused, %u right)\n", ends, busy, right);
    CHECK(ends > 5 && busy > 0 && right > 5);
}

int main(void) {
    char top[] = "/tmp/ctrl_repl.XXXXXX", cmd[100];
    printf("test_ctrl_repl\n");
    signal(SIGPIPE, SIG_IGN);
    CHECK(mkdtemp(top) && (g_dir = open(top, O_RDONLY | O_DIRECTORY)) >= 0 && ctl_crypto_new(&C) != CTL_ERR);
    P = calloc(1, sizeof(*P));
    for (unsigned i = 0; i < 10; i++) snprintf(P->peer[i].name, sizeof(P->peer[i].name), "p%u", i);
    RUN(heads);
    RUN(tables);
    RUN(batches);
    RUN(others);
    RUN(whose_batch);
    RUN(left_between);
    RUN(vectors);
    RUN(plans);
    RUN(spool);
    RUN(places);
    RUN(trouble);
    RUN(many_buckets);
    RUN(many);
    RUN(too_many);
    RUN(standing);
    RUN(steps_of);
    RUN(named);
    RUN(stands);
    RUN(ages);
    RUN(differences);
    RUN(wrong);
    RUN(memory);
    snprintf(cmd, sizeof(cmd), "rm -rf %s", top);
    CHECK(system(cmd) == 0);
    for (int i = 0; i < CTL_CALLS; i++) free(A[i].tlv);
    free(P);
    ctl_crypto_free(C);
    printf("test_ctrl_repl: all tests passed\n");
    return 0;
}
