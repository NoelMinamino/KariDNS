#ifndef CTRL_SUB_WORLD_H
#define CTRL_SUB_WORLD_H

/*
 * ctrl_sub_world.h - the world around src/ctrld/ctrl_sub.c for its tests, in one process and with a clock that the test moves:
 *
 *   U[]   up to four upstreams: the responder of src/ctl/ and the feeds of src/ctrld/ctrl_repl.c as they are, and in place of their server a few zones that the test changes (KCR1)
 *   net   datagrams with a delay, which can be lost
 *   B     in place of the server that takes the zones (KCA1): it keeps the rules of docs/kdctl1-spec.md 14.11, checks that the other side does, and asks for what is missing
 *   R     the one that is tested
 *
 * The content of a zone is made from its number and its version, and its id is the SHA-384 of the content.
 */
#pragma GCC diagnostic ignored "-Wunused-function"
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "ctl_fake_pq.h"
#include "ctl_test.h"
#include "ctl_txrec.h"
#include "ctrl_ages.h"
#include "ctrl_client.h"
#include "ctrl_repl.h"
#include "ctrl_sub.h"
#include "no_fsync.h"

#define W_UPS 4
#define W_FEEDS 16
#define W_ZONES 2000
#define W_QUEUE 16384

static ctl_crypto_t *C;
static ctl_now_t g_now;
static char g_top[200];

ctl_now_t w_now(void);                           /* the clock of ctrl_up.c and ctrl_repl.c (tests/ctrl_up_clock.c, ctrl_repl_clock.c) */
ctl_now_t w_now(void) { return g_now; }
extern const ctrl_repl_t *w_full;                /* the one whose file system has less than 10 % left (ctrl_repl_clock.c) */
const ctrl_repl_t *w_full;
bool w_feed_changes(const ctrl_repl_t *r, const uint8_t *from, uint8_t *out, size_t cap, size_t *len, uint8_t to[KRM_ID_LEN]);      /* (there as well) */
void w_feed_id(const ctrl_repl_t *r, uint8_t id[KRM_ID_LEN]);
void w_waits(ctrl_repl_t *r);

/* === zones ============================================================================================================================================ */

typedef struct { uint8_t w[64]; uint16_t n; } nm_t;
static nm_t nm(unsigned i) {
    nm_t x;
    const int l = snprintf((char *)x.w + 1, 60, "z%04u", i);
    x.w[0] = (uint8_t)l;
    memcpy(x.w + 1 + l, "\4test", 6);
    x.n = (uint16_t)(l + 7);
    return x;
}
static int nm_no(const uint8_t *p, size_t n) {
    unsigned i;
    if (n != 12 || p[0] != 5 || sscanf((const char *)p + 1, "z%4u", &i) != 1 || i >= W_ZONES) return -1;
    const nm_t x = nm(i);
    return memcmp(x.w, p, n) == 0 ? (int)i : -1;
}
static void w_content(unsigned i, unsigned version, uint8_t *p, size_t n) {
    uint64_t x = (uint64_t)i << 32 | version;
    for (size_t k = 0; k < n; k++) p[k] = (uint8_t)((x = x * 6364136223846793005ull + 1442695040888963407ull) >> 60);      /* (it can be packed, but not to nothing) */
}
typedef struct { bool there, bad; unsigned version; size_t size; uint8_t id[48]; bool old; ctl_when_t when; size_t diff; uint8_t before[48]; bool secret; } wz_t;             /* bad: the server there cannot read it to its end; old: it is older than its feed; diff: the server there has a difference of so many octets from the version `before`; secret: it does not say with the zone how old that is */
static void wz_set(wz_t *z, unsigned i, unsigned version, size_t size) {
    uint8_t *const p = malloc(size + 1);
    w_content(i, version, p, size);
    *z = (wz_t){ .there = true, .version = version, .size = size };
    CHECK(ctl_hash1(C, p, size, z->id) == CTL_OK);
    free(p);
}

/* === the network ======================================================================================================================================= */

typedef struct { uint64_t at; int up; bool to_server; uint16_t len; uint8_t d[CTL_DGRAM_MAX]; } pkt_t;
static pkt_t g_q[W_QUEUE];
static unsigned g_qh, g_qn;
static uint64_t g_delay = 1000;                  /* one way */
static unsigned g_loss;                          /* per 1,000 */
static uint64_t g_octets;                        /* of all datagrams, both ways */
static uint64_t g_moved;                         /* datagrams and frames: something has gone on */

static void net_put(int up, bool to_server, const uint8_t *d, size_t len) {
    g_octets += len;
    if (t_rand() % 1000 < g_loss || g_qn == W_QUEUE) return;
    pkt_t *const p = &g_q[(g_qh + g_qn++) % W_QUEUE];
    *p = (pkt_t){ .at = g_now.mono + g_delay, .up = up, .to_server = to_server, .len = (uint16_t)len };
    memcpy(p->d, d, len);
}

/* === the upstreams ========================================================================================================================================= */

typedef struct { bool on; char name[16]; uint64_t def; wz_t z[W_ZONES]; bool dirty, incomplete, aged; ctl_when_t when; } wfeed_t;       /* aged: its zones do not begin there */
typedef struct wup {
    int no;
    char name[8], dir[220];                       /* the name of its profile; its state directory */
    ctl_addr_t addr, client;
    uint8_t seed[32], loc[CTL_LOCATOR_LEN];
    uint8_t replay[CTL_REPLAY_FILE];
    int dirfd;
    /* its process */
    bool known;                                  /* the peer was enrolled: there is a replay record */
    bool up, cut;                                /* cut: nothing goes in or out */
    ctl_resp_t *r;
    ctrl_repl_t *rp;
    ctrl_bulk_reg_t g;
    int to, from, ends[2];                       /* ends: what the process itself has of the two pipes */
    uint8_t in[4096];
    size_t nin;
    bool greeted;
    bool holds;                                  /* a zone that is asked for has to wait */
    bool secret;                                 /* its server says of no zone how old it is */
    bool stands;                                 /* its karidns-ctrl gets no CPU */
    int sock;                                    /* the other end of the socket to it; -1: none */
    uint64_t changes;                            /* REPL_CHANGES; not in rpcs */
    uint64_t cancels;                            /* a zone that was asked for, and that nobody waits for any more */
    uint64_t rpcs, gets, plans, roots, let_go;   /* roots: of the gets; let_go: manifests and buckets whose transfer did not come to its end */
    wfeed_t *f;
    /* hostile, or in trouble: true: the call was answered, or the object is another one */
    bool (*exec)(struct wup *u, ctl_call_t *k, ctl_now_t now, const uint8_t *body, size_t len);
    int (*open)(struct wup *u, uint16_t type, const uint8_t id[CTL_HASH_LEN], uint8_t **p, size_t *len);      /* CTL_ERR_AGAIN: the real one; CTL_OK: the packed octets at *p, of malloc() */
    int many;                                    /* how REPL_BUCKETS is answered, W_MANY_* */
    uint64_t manys;                              /* how many of them there were */
    uint64_t wants_has;                          /* zones that karidns-ctrl there has asked its server for as a difference */
    ctrl_bulk_type_t type[3];
    const ctrl_bulk_type_t *real[3];
} wup_t;
/* as it is; every bucket is to be fetched by itself; then what is wrong, or no answer */
enum { W_MANY_REAL = 0, W_MANY_ALONE, W_MANY_BIT, W_MANY_OTHER, W_MANY_CUT, W_MANY_LONG, W_MANY_BEHIND, W_MANY_NONE, W_MANY_NO_TLV, W_MANY_BUSY, W_MANY_FAILED, W_MANY_SILENT, W_MANY_N };
static wup_t U[W_UPS];
static bool g_changes;                           /* the upstreams answer REPL_CHANGES; else they do not know what has changed, and a root comes each time */
static ctl_sigkey_t g_me;                        /* the key of the one that is tested */
static uint8_t g_seed[32];

static void u_send(void *arg, const ctl_addr_t *to, const ctl_addr_t *from, const uint8_t *d, size_t len) {
    wup_t *const u = arg;
    CHECK(ctl_addr_eq(from, &u->addr));
    if (!u->cut && ctl_addr_eq(to, &u->client)) net_put(u->no, false, d, len);
}
static int u_ok(void *arg) { (void)arg; return CTL_OK; }
static int u_save_server(void *arg, const uint8_t *a, const uint8_t *b) { (void)arg; (void)a; (void)b; return CTL_OK; }
static int u_replay(void *arg, size_t off, const uint8_t rec[CTL_REPLAY_REC]) {
    memcpy(((wup_t *)arg)->replay + off, rec, CTL_REPLAY_REC);
    return CTL_OK;
}
/* A bucket as the real server gives it out by itself, unpacked; NULL: there is none */
static uint8_t *u_bucket(wup_t *u, const uint8_t id[48], uint32_t *len) {
    static uint8_t p[2000000];
    ctl_bulk_desc_t d = { .chunk_size = CTL_CHUNK_DEFAULT };
    ctl_bulk_io_t io;
    void *o;
    if (u->real[1]->get_open(u->real[1]->arg, "me", id, &d, &io, &o) != CTL_OK) return NULL;
    CHECK(d.total_len <= sizeof(p) && io.read(io.arg, 0, p, (size_t)d.total_len) == CTL_OK);
    u->real[1]->end(u->real[1]->arg, o, CTL_BULK_COMPLETE, 0);
    uLongf n = KRM_BUCKET_MAX;
    uint8_t *const c = malloc(n);
    if (p[6]) CHECK(uncompress(c, &n, p + 8, (uLong)(d.total_len - 8)) == Z_OK);
    else memcpy(c, p + 8, n = (uLongf)(d.total_len - 8));
    *len = (uint32_t)n;
    return c;
}
/* An answer to REPL_BUCKETS that is not the real one.  The second bucket is the wrong one, if there is a second one */
static void w_many(wup_t *u, ctl_call_t *k, ctl_now_t now, const uint8_t *body, size_t len) {
    static uint8_t t[CTL_RPC_REQ_MAX];
    ctl_tlv_t z;
    size_t n = CTL_TLV_HDR, last = 0;
    CHECK(ctl_tlv_find(body, len, CTL_T_BUCKETS, &z) && z.len && z.len % 48 == 0 && z.len <= 128 * 48);
    if (u->many == W_MANY_SILENT) return;        /* (its place is free when nobody waits any more: u_turn()) */
    const unsigned all = (unsigned)(z.len / 48), bad = all > 1;
    for (unsigned i = 0; i < all; i++) {
        uint32_t l = 0;
        uint8_t *const p = u_bucket(u, z.val + 48 * (u->many == W_MANY_OTHER ? all - 1 - i : i), &l);
        if (!p || u->many == W_MANY_ALONE || n + 4 + l > 60000) l = 0;
        ctl_put32(t + n, l);
        if (l) memcpy(t + n + 4, p, l);
        free(p);
        if (l && i == bad && u->many == W_MANY_BIT) t[n + 4 + l / 2] ^= 1;
        last = n;
        n += 4 + l;
    }
    if (u->many == W_MANY_CUT) n -= 1;
    if (u->many == W_MANY_LONG) ctl_put32(t + last, 0xffffffffu);
    if (u->many == W_MANY_BEHIND) memset(t + n, 0, 400), n += 400;
    if (u->many == W_MANY_NONE) n = CTL_TLV_HDR;
    ctl_put16(t, u->many == W_MANY_NO_TLV ? CTL_T_ZONES : CTL_T_BUCKETS);
    ctl_put32(t + 2, (uint32_t)(n - CTL_TLV_HDR));
    const uint16_t status = u->many == W_MANY_BUSY ? CTL_ST_BUSY : u->many == W_MANY_FAILED ? CTL_ST_FAILED : CTL_ST_OK;
    ctl_rpc_finish(&u->r->rpc, k, now.mono, status, t, status ? 0 : n);
}
static void u_exec(void *arg, ctl_call_t *k, ctl_now_t now, const uint8_t *body, size_t len) {
    wup_t *const u = arg;
    if (k->op->op == CTL_OP_REPL_CHANGES) {
        u->changes++;
        if (!g_changes) return ctl_rpc_finish(&u->r->rpc, k, now.mono, CTL_ST_PRECONDITION, NULL, 0);
    } else {
        u->rpcs++;
    }
    u->manys += k->op->op == CTL_OP_REPL_BUCKETS;
    if (u->many && k->op->op == CTL_OP_REPL_BUCKETS) return w_many(u, k, now, body, len);
    u->plans += k->op->op == CTL_OP_REPL_PLAN;
    if (u->exec && u->exec(u, k, now, body, len)) return;
    ctrl_repl_exec(u->rp, k, now, body, len);
}
static void u_bulk(void *arg, ctl_session_t *s, ctl_now_t now) { ctrl_bulk_serve(&((wup_t *)arg)->g, s, "me", CTL_R_ALL, now); }
static void u_session_end(void *arg, ctl_session_t *s) { ctrl_bulk_session_end(&((wup_t *)arg)->g, s); }

/* the objects go through here, so that a test can put others in their place */
typedef struct { const ctrl_bulk_type_t *real; void *obj; uint8_t *p; } wobj_t;
static int wobj_read(void *arg, uint64_t off, uint8_t *p, size_t n) {
    memcpy(p, ((wobj_t *)arg)->p + off, n);
    return CTL_OK;
}
static int u_open(void *arg, const char *peer, const uint8_t id[CTL_HASH_LEN], ctl_bulk_desc_t *d, ctl_bulk_io_t *io, void **obj) {
    const ctrl_bulk_type_t *const t = arg;
    wup_t *u = U;
    while (!(t >= u->type && t < u->type + 3)) u++;
    wobj_t *const o = calloc(1, sizeof(*o));
    size_t len = 0;
    const uint16_t type = u->real[t - u->type]->type;
    int rc = u->open ? u->open(u, type, id, &o->p, &len) : CTL_ERR_AGAIN;
    u->gets++;
    u->roots += type == REPL_OBJ_ROOT;
    if (rc == CTL_ERR_AGAIN) {
        o->real = u->real[t - u->type];
        rc = o->real->get_open(o->real->arg, peer, id, d, io, &o->obj);
    } else if (rc == CTL_OK) {
        *io = (ctl_bulk_io_t){ wobj_read, NULL, o };
        if (d->chunk_size > CTL_CHUNK_DEFAULT) d->chunk_size = CTL_CHUNK_DEFAULT;
        d->total_len = len;
        CHECK(ctl_bulk_describe(C, io, d) == CTL_OK);
    }
    if (rc != CTL_OK) free(o);
    else *obj = o;
    return rc;
}
static void u_end(void *arg, void *obj, ctl_bulk_result_t result, uint64_t resume) {
    wobj_t *const o = obj;
    for (int i = 0; i < W_UPS; i++) for (int k = 0; k < 2; k++) if (arg == &U[i].type[k]) U[i].let_go += result != CTL_BULK_COMPLETE;
    if (o->real) o->real->end(o->real->arg, o->obj, result, resume);
    free(o->p);
    free(o);
}

static uint64_t u_turn(wup_t *u);
static void u_raw(wup_t *u, const uint8_t *b, size_t n) {
    int waiting = 0;
    if (!u->stands && ioctl(u->ends[0], FIONREAD, &waiting) == 0 && waiting == 0) w_waits(u->rp);
    for (int i = 0; n; i++) {
        const ssize_t k = write(u->to, b, n);
        if (k < 0) {
            CHECK(errno == EAGAIN && i < 100000);
            ctrl_repl_read(u->rp);
            (void)ctrl_repl_turn(u->rp, g_now);
            continue;
        }
        b += k;
        n -= (size_t)k;
        g_moved++;
    }
}
/* what the server there says of its feeds, and of the zones that have changed */
static void u_feeds(wup_t *u) {
    static uint8_t b[CTL_KCR_MAX];
    char me[] = "me", *const peers[] = { me };
    unsigned n = 0;
    for (; n < W_FEEDS && u->f[n].on; n++) u_raw(u, b, ctl_kcr_put_feed(b, (uint16_t)n, u->f[n].def, u->f[n].name, peers, 1));
    u_raw(u, b, ctl_kcr_put_feeds(b, (uint16_t)n));
}
static void u_zone(wup_t *u, unsigned feed, unsigned i) {
    static uint8_t b[CTL_KCR_WANT_MAX];
    const wz_t *const z = &u->f[feed].z[i];
    const nm_t x = nm(i);
    u_raw(u, b, z->there ? ctl_kcr_put_zone(b, (uint16_t)feed, x.w, x.n, z->version, z->size, z->id) : ctl_kcr_put_gone(b, (uint16_t)feed, x.w, x.n));
}
static int64_t w_ms(void) { return (int64_t)(g_now.mono / 1000); }
static void u_old(wup_t *u, unsigned feed, unsigned i) {
    uint8_t b[100];
    const wz_t *const z = &u->f[feed].z[i];
    const nm_t x = nm(i);
    u_raw(u, b, ctl_kcr_put_old(b, (uint16_t)feed, x.w, x.n, z->old ? ctl_age(w_ms(), z->when) : CTL_AGE_NONE));
}
static void u_age(wup_t *u, unsigned feed) {
    uint8_t b[32];
    u_raw(u, b, u->f[feed].aged ? ctl_kcr_put_age_at(b, (uint16_t)feed, w_ms(), u->f[feed].when) : ctl_kcr_put_age(b, (uint16_t)feed, 0));
}
/* A new version of a zone, and the difference from the one before.  What it says is of no matter here: "KRD1", both ids, and any octets */
static void u_diff(wup_t *u, unsigned feed, unsigned i, unsigned version, size_t size, size_t diff) {
    uint8_t b[400];
    wz_t *const z = &u->f[feed].z[i];
    const nm_t x = nm(i);
    const wz_t was = *z;
    CHECK(was.there && (diff == 0 || diff >= 100));
    wz_set(z, i, version, size);
    z->diff = diff;
    memcpy(z->before, was.id, 48);
    if (u->up) u_zone(u, feed, i);
    if (u->up && diff) u_raw(u, b, ctl_kcr_put_diff(b, (uint16_t)feed, x.w, x.n, was.id, z->id, diff));
    u->f[feed].dirty = true;
}
static void u_no_diff(wup_t *u, unsigned feed, unsigned i) {
    uint8_t b[400];
    const nm_t x = nm(i);
    u_raw(u, b, ctl_kcr_put_diff(b, (uint16_t)feed, x.w, x.n, NULL, NULL, 0));
}
static void u_complete(wup_t *u, unsigned feed) {
    uint8_t b[32];
    if (u->f[feed].aged) u_age(u, feed);
    u_raw(u, b, ctl_kcr_put_complete(b, (uint16_t)feed));
}
static void u_all(wup_t *u, unsigned feed) {
    for (unsigned i = 0; i < W_ZONES; i++) if (u->f[feed].z[i].there) u_zone(u, feed, i);
    for (unsigned i = 0; i < W_ZONES; i++) if (u->f[feed].z[i].there && u->f[feed].z[i].old) u_old(u, feed, i);
    if (!u->f[feed].incomplete) u_complete(u, feed);
}

/* The process there starts, with the zones that it has */
static void u_start(wup_t *u) {
    static const ctl_resp_cb_t CB = { .send = u_send, .save_peers = u_ok, .save_server = u_save_server, .write_replay = u_replay, .exec = u_exec, .bulk = u_bulk, .session_end = u_session_end };
    ctl_resp_cb_t cb = CB;
    int a[2], b[2];
    uint8_t h[32];
    CHECK(!u->up && pipe2(a, O_NONBLOCK) == 0 && pipe2(b, O_NONBLOCK) == 0);
    cb.arg = u;
    memset(&u->g, 0, sizeof(u->g));
    ctrl_bulk_reg_t real = { .c = C };
    u->rp = ctrl_repl_open(C, u->dirfd, a[0], b[1], &real);
    CHECK(u->rp && real.ntypes == 3);
    u->g.c = C;
    for (unsigned i = 0; i < 3; i++) {
        u->real[i] = real.type[i];
        u->type[i] = (ctrl_bulk_type_t){ .type = real.type[i]->type, .right_get = CTL_R_BULK_GET, .get_open = u_open, .end = u_end, .arg = &u->type[i] };
        CHECK(ctrl_bulk_register(&u->g, &u->type[i]));
    }
    u->to = a[1];
    u->from = b[0];
    u->ends[0] = a[0];
    u->ends[1] = b[1];
    u->nin = 0;
    u->greeted = false;
    CHECK(ctl_resp_new(&u->r, C, &cb, u->name, u->seed, NULL, 1000000000, CTL_MSEC, g_now) == CTL_OK);
    ctrl_repl_attach(u->rp, u->r);
    const ctl_peer_load_t p = { .name = "me", .rights = CTL_R_ALL, .key[0] = { .state = CTL_KEY_ACTIVE, .pk = g_me.pk }, .loc[0] = { .used = true, .locator = u->loc } };
    CHECK(ctl_resp_load_peer(u->r, &p, g_now) >= 0);
    if (u->known) {
        CHECK(ctl_resp_load_replay(u->r, u->replay, sizeof(u->replay), g_now) == 0);
    } else {                                     /* as after an enrollment */
        const int rec = ctl_replay_create(&u->r->replay, u->loc);
        CHECK(rec >= 0);
        for (int l = 0; l < CTL_LOCATORS; l++) if (u->r->loc[l].used && u->r->loc[l].replay < 0) u->r->loc[l].replay = rec;
        u->known = true;
    }
    u->up = true;
    u_raw(u, h, ctl_kcr_put_hello(h));
    u_feeds(u);
    for (unsigned i = 0; i < W_FEEDS && u->f[i].on; i++) u_all(u, i);
}
/* It is killed: nobody is told */
static void u_stop(wup_t *u) {
    if (!u->up) return;
    u->cut = true;
    ctl_resp_free(u->r);
    ctrl_repl_free(u->rp);
    close(u->to);
    close(u->from);
    close(u->ends[0]);
    close(u->ends[1]);
    u->up = u->cut = false;
}

/* a zone of a feed has this version now; version 0: it is gone.  u_told() says it to the peers */
static void u_set(wup_t *u, unsigned feed, unsigned i, unsigned version, size_t size) {
    wfeed_t *const f = &u->f[feed];
    if (version) wz_set(&f->z[i], i, version, size);
    else f->z[i] = (wz_t){ .there = false };
    if (u->up) u_zone(u, feed, i);
    f->dirty = true;
}
static void u_told(wup_t *u) {
    for (unsigned i = 0; i < W_FEEDS; i++) {
        if (u->f[i].dirty && u->up && !u->f[i].incomplete) u_complete(u, i);
        u->f[i].dirty = false;
    }
}
static void u_feed(wup_t *u, unsigned no, const char *name, unsigned zones, size_t size) {
    static uint64_t def;
    wfeed_t *const f = &u->f[no];
    memset(f, 0, sizeof(*f));
    f->on = true;
    f->def = ++def;
    snprintf(f->name, sizeof(f->name), "%s", name);
    for (unsigned i = 0; i < zones; i++) wz_set(&f->z[i], i, 1, size);
    if (!u->up) return;
    u_feeds(u);
    u_all(u, no);
}

/* one WANT: the zone as it is now */
static void u_want(wup_t *u, const ctl_kcr_t *f) {
    static uint8_t b[CTL_KCR_MAX];
    uint8_t h[128];
    const int i = nm_no(f->zone, f->zone_len);
    const wz_t *const z = i >= 0 && f->feed < W_FEEDS ? &u->f[f->feed].z[i] : NULL;
    const uint64_t token = f->token;
    if (!z || !z->there) {
        u_raw(u, h, ctl_kcr_put_end(h, token, CTL_KCR_NOT_THERE, 0, NULL));
        return;
    }
    const wz_t now = *z;                         /* (a turn below can change it) */
    const bool diff = now.diff && memcmp(f->has, now.before, 48) == 0;
    u->wants_has += !ctl_is_zero(f->has, 48);
    const size_t size = diff ? now.diff : now.size;
    uint8_t *const c = malloc(size + 1);
    w_content((unsigned)i, now.version, c, size);
    if (diff) {
        memcpy(c, "KRD1", 4);
        memcpy(c + 4, now.before, 48);
        memcpy(c + 52, now.id, 48);
    }
    const wfeed_t *const wf = &u->f[f->feed];
    u_raw(u, h, ctl_kcr_put_begin(h, token, diff ? CTL_KCR_KRD1 : CTL_KCR_WHOLE, now.secret || u->secret ? CTL_AGE_NONE : now.old ? ctl_age(w_ms(), now.when) : wf->aged ? ctl_age(w_ms(), wf->when) : 0));
    for (size_t at = 0, n; at < size; at += n) {
        n = size - at < CTL_KCR_DATA_MAX ? size - at : CTL_KCR_DATA_MAX;
        memcpy(b + CTL_KCR_HDR + 8, c + at, n);
        (void)ctl_kcr_put_data(b, token, n);
        u_raw(u, b, CTL_KCR_HDR + 8 + n);
    }
    u_raw(u, h, now.bad ? ctl_kcr_put_end(h, token, CTL_KCR_FAILED, 0, NULL) : ctl_kcr_put_end(h, token, CTL_KCR_OK, size, now.id));
    free(c);
}

static uint64_t u_turn(wup_t *u) {
    const char *why;
    char line[1400];
    if (!u->up) return UINT64_MAX;
    ctrl_repl_read(u->rp);
    const uint64_t a = ctrl_repl_turn(u->rp, g_now), b = ctl_resp_tick(u->r, g_now);
    while (ctrl_repl_says(u->rp, g_now, line, sizeof(line)) != REPL_QUIET) { }
    if (ctrl_repl_over(u->rp, &why)) {
        fprintf(stderr, "upstream %s: %s\n", u->name, why ? why : "the pipe has ended");
        CHECK(!"the upstream goes on");
    }
    const ssize_t n = u->holds ? 0 : read(u->from, u->in + u->nin, sizeof(u->in) - u->nin);
    if (n > 0) {
        u->nin += (size_t)n;
        g_moved++;
    }
    for (;;) {
        ctl_kcr_t f;
        const int k = ctl_kcr_next(u->in, u->nin, CTL_KCR_DAEMON, !u->greeted, &f);
        CHECK(k >= 0);
        if (k == 0) break;
        if (f.type == CTL_KCR_WANT) u_want(u, &f);
        u->cancels += f.type == CTL_KCR_CANCEL;
        u->greeted = true;
        memmove(u->in, u->in + k, u->nin - (size_t)k);
        u->nin -= (size_t)k;
    }
    return a < b ? a : b;
}

/* === the server that takes the zones ============================================================================================================================ */

typedef struct { bool open, begun; uint32_t number; unsigned sub; uint8_t object; int what; uint8_t want[48]; } bneed_t;      /* what: the bucket, or the zone */
typedef struct {
    bool on;
    uint32_t number;
    char feed[16];
    unsigned nup;
    ctl_kca_up_t up[4];
    /* manifests */
    bool heard;                                  /* the one in force had a FRESH */
    bool have, pending;                          /* one is in force; one is being fetched */
    uint8_t id[48], pend_id[48];
    krm_root_t root, pend;
    bool got[KRM_BUCKETS];                       /* of the pending one */
    uint8_t *bucket[KRM_BUCKETS], *pend_bucket[KRM_BUCKETS];
    size_t bucket_len[KRM_BUCKETS], pend_len[KRM_BUCKETS];
    /* zones */
    bool listed[W_ZONES], held[W_ZONES];
    uint8_t want[W_ZONES][48], id_of[W_ZONES][48];
    bool whole[W_ZONES];                         /* the difference did not fit: the next need names no version */
    unsigned krd1, misfits;                      /* differences that were taken; that did not fit */
    uint8_t kind;                                /* of the zone that comes */
    uint64_t retry, turn;                        /* turn: the next manifest does not come into force before that */
    /* how old they are: when each version was known to be the present one, for all that it was told; and the marks of the last list */
    ctl_when_t known, when[W_ZONES], zwhen;      /* zwhen: of the zone that comes, or of the manifest */
    ctl_when_t comes, reach;                     /* the time of the manifest that is under way; the latest one of those that were in force: STATE has it, and without a manifest that of the newest zone */
    bool marked[W_ZONES], zmarked;
    unsigned over;                               /* while the next list comes this zone comes over from another feed, which a STATE says; 0: none */
    bool had;                                    /* it has the id of the manifest that was in force before the start */
    unsigned came;                               /* ... it did: that list is not for it, and FRESH goes past it until the next one */
    int64_t begun;                               /* when the object began: the ages in a list count from there */
    unsigned lists;
    /* the object that comes */
    uint64_t token;                              /* 0: none */
    bool done;                                   /* its DONE went out before its END */
    uint8_t object, oid[48];
    bneed_t *need;
    unsigned nopen;                              /* needs that have not ended, and for what */
    bool zone_open[W_ZONES], bucket_open[KRM_BUCKETS];
    uint8_t *mem;
    size_t len, cap;
    /* what was said */
    unsigned fresh, links, roots, taken, broke, not_there, deleted, buckets;
    unsigned diffs;                              /* of the roots: those that came as changes */
    unsigned moves;                              /* from one upstream to another */
    char no_text[201];                           /* the last LINK 0 */
    uint8_t fresh_id[48];
    int link_up, link_state;
    char link_text[201];
    uint64_t fresh_at, root_at;
} bsub_t;
static struct {
    bsub_t s[W_FEEDS];
    bneed_t need[4096];
    uint32_t needs, subs;
    uint64_t last_token;
    bool greeted, deaf;                          /* deaf: it does not read */
    uint8_t *in, *out;
    size_t nin, nout, out_cap;
    int rd, wr;
    /* what it does with the next ones */
    unsigned roots_later, zones_wrong, zones_refused;
    bool refuse;                                 /* the next manifest, whenever it comes */
    uint8_t refused[48];
    unsigned no_changes;                         /* it does not take the next ones: DONE 3 */
    unsigned changes_wrong;                      /* how often they did not lead where their id says */
    unsigned at_begin;                           /* it says DONE 3 when a manifest begins */
    unsigned crossed;                            /* END 0 behind such a DONE */
    size_t enough;                               /* DONE after so many octets of a zone; 0: never */
    unsigned early;                              /* how often it did */
    bool lazy;                                   /* it asks for no zone */
    bool slow;                                   /* as the real one: a manifest comes into force once a second at most */
    bool deaf_at_zone;                           /* ... and is deaf as soon as one begins */
    bool gone_ok;                                /* frames for a sub that is gone may come */
} B;

static void b_put(const uint8_t *p, size_t n) {
    if (B.nout + n > B.out_cap) CHECK((B.out = realloc(B.out, B.out_cap = 2 * (B.nout + n) + 65536)) != NULL);
    memcpy(B.out + B.nout, p, n);
    B.nout += n;
}
static void b_write(void) {
    while (B.nout) {
        const ssize_t k = write(B.wr, B.out, B.nout);
        if (k <= 0) return;
        memmove(B.out, B.out + k, B.nout - (size_t)k);
        B.nout -= (size_t)k;
        g_moved++;
    }
}
static bsub_t *b_sub(uint32_t number) {
    for (unsigned i = 0; i < W_FEEDS; i++) if (B.s[i].on && B.s[i].number == number) return &B.s[i];
    return NULL;
}
static void b_list(void) {
    uint8_t b[CTL_KCA_SUB_MAX];
    unsigned n = 0;
    for (unsigned i = 0; i < W_FEEDS; i++) {
        const bsub_t *const x = &B.s[i];
        if (!x->on) continue;
        const size_t k = ctl_kca_put_sub(b, x->number, x->feed, x->up, x->nup);
        CHECK(k);
        b_put(b, k);
        n++;
    }
    b_put(b, ctl_kca_put_subs(b, n));
}
static void b_state(const bsub_t *x) {
    uint8_t b[128];
    ctl_when_t t = ctl_when_later(x->known, x->reach);
    for (unsigned z = 0; z < W_ZONES && !x->have; z++) if (x->held[z]) t = ctl_when_later(t, x->when[z]);
    const size_t n = !x->have && x->had ? ctl_kca_put_had(b, x->number, x->id, ctl_age(w_ms(), t)) : ctl_kca_put_state(b, x->number, x->have ? x->id : NULL, ctl_age(w_ms(), t));
    ctl_kca_put_mark(b, w_ms(), t);
    b_put(b, n);
}
/* a feed that is taken, from these upstreams (their numbers, -1 at the end) */
static bsub_t *b_take(unsigned i, const char *feed, const int *ups) {
    bsub_t *const x = &B.s[i];
    CHECK(!x->on);
    memset(x, 0, sizeof(*x));
    x->on = true;
    x->number = ++B.subs;
    x->link_state = -1;
    x->known = x->comes = x->reach = CTL_WHEN_NEVER;
    snprintf(x->feed, sizeof(x->feed), "%s", feed);
    for (; ups[x->nup] >= 0; x->nup++) {
        snprintf(x->up[x->nup].name, sizeof(x->up[0].name), "%s", U[ups[x->nup]].name);
        x->up[x->nup].addr = U[ups[x->nup]].addr;
    }
    return x;
}
static void b_forget(bsub_t *x) {
    for (unsigned i = 0; i < KRM_BUCKETS; i++) free(x->bucket[i]), free(x->pend_bucket[i]);
    free(x->mem);
    for (unsigned i = 0; i < 4096; i++) if (B.need[i].open && B.need[i].sub == (unsigned)(x - B.s)) B.need[i].open = false;
    memset(x, 0, sizeof(*x));
}

static bool *b_open_at(bneed_t *n) { return n->object == CTL_KCA_ZONE ? &B.s[n->sub].zone_open[n->what] : &B.s[n->sub].bucket_open[n->what]; }
static void b_end(bneed_t *n) {
    CHECK(n->open && *b_open_at(n));
    *b_open_at(n) = n->open = false;
    B.s[n->sub].nopen--;
}
static void b_need(bsub_t *x, uint8_t object, int what, const uint8_t want[48], const uint8_t *has) {
    uint8_t b[CTL_KCA_HDR + 400];
    unsigned i = 0;
    while (B.need[i].open) CHECK(++i < 4096);
    B.need[i] = (bneed_t){ .open = true, .number = ++B.needs, .sub = (unsigned)(x - B.s), .object = object, .what = what };
    memcpy(B.need[i].want, want, 48);
    CHECK(!*b_open_at(&B.need[i]));
    *b_open_at(&B.need[i]) = true;
    x->nopen++;
    const nm_t z = object == CTL_KCA_ZONE ? nm((unsigned)what) : (nm_t){ .n = 0 };
    b_put(b, ctl_kca_put_need(b, B.need[i].number, x->number, object, want, has, object == CTL_KCA_ZONE ? z.w : NULL, z.n));
}

/* the pending manifest has all its buckets */
static void b_in_force(bsub_t *x) {
    for (unsigned i = 0; i < KRM_BUCKETS; i++) {
        if (krm_root_has(&x->pend, i) && x->got[i]) {
            free(x->bucket[i]);
            x->bucket[i] = x->pend_bucket[i];
            x->bucket_len[i] = x->pend_len[i];
            x->pend_bucket[i] = NULL;
        } else if (!krm_root_has(&x->pend, i)) {
            free(x->bucket[i]);
            x->bucket[i] = NULL;
        }
        free(x->pend_bucket[i]);
        x->pend_bucket[i] = NULL;
    }
    x->root = x->pend;
    memcpy(x->id, x->pend_id, 48);
    x->have = true;
    x->pending = false;
    x->reach = ctl_when_later(x->reach, x->comes);
    x->heard = false;
    memset(x->listed, 0, sizeof(x->listed));
    for (unsigned i = 0; i < KRM_BUCKETS; i++) {
        krm_bucket_t b;
        krm_entry_t e;
        const char *why;
        if (!krm_root_has(&x->root, i)) continue;
        CHECK(x->bucket[i] && krm_bucket_open(&b, i, x->bucket[i], x->bucket_len[i], &why));
        while (krm_bucket_next(&b, &e)) {
            const int z = nm_no(e.name, e.name_len);
            CHECK(z >= 0);
            x->listed[z] = true;
            memcpy(x->want[z], e.id, 48);
            if (e.state != KRM_PRESENT) memcpy(x->want[z], x->id_of[z], 48);
        }
    }
    for (unsigned z = 0; z < W_ZONES; z++) if (x->held[z] && !x->listed[z]) x->held[z] = false, x->deleted++;
    b_state(x);
}
/* asks for everything that is missing and not asked for yet */
static void b_want(bsub_t *x) {
    if (x->pending) {
        bool all = true;
        for (unsigned i = 0; i < KRM_BUCKETS; i++) {
            if (!krm_root_has(&x->pend, i) || x->got[i]) continue;
            if (x->have && krm_root_has(&x->root, i) && memcmp(x->root.id[i], x->pend.id[i], 48) == 0) continue;
            all = false;
            if (x->bucket_open[i] || x->nopen >= CTL_KCA_NEEDS || g_now.mono < x->retry) continue;
            b_need(x, CTL_KCA_BUCKET, (int)i, x->pend.id[i], NULL);
        }
        if (all && g_now.mono >= x->turn) {
            b_in_force(x);
            x->turn = B.slow ? g_now.mono + CTL_SEC : 0;
        }
    }
    if (!x->have || B.lazy || g_now.mono < x->retry) return;
    if (x->nopen > CTL_KCA_NEEDS / 2) return;
    for (unsigned k = 0; k < W_ZONES && x->nopen < CTL_KCA_NEEDS; k++) {
        const unsigned z = (k * 7 + 3) % W_ZONES;                         /* (in any order) */
        if (!x->listed[z] || (x->held[z] && memcmp(x->want[z], x->id_of[z], 48) == 0) || ctl_is_zero(x->want[z], 48) || x->zone_open[z]) continue;
        b_need(x, CTL_KCA_ZONE, (int)z, x->want[z], x->held[z] && !x->whole[z] ? x->id_of[z] : NULL);
    }
}
static void b_done(bsub_t *x, uint8_t result) {
    uint8_t b[64];
    b_put(b, ctl_kca_put_done(b, x->token, result));
    x->taken += result == CTL_KCA_TAKEN;
}

/* The manifest in force with these changes (13.5) is the pending one, and it is whole.  false: it is not the one with this id */
static int by_name(const void *a, const void *b) {
    const krm_entry_t *const x = a, *const y = b;
    const int c = memcmp(x->name, y->name, x->name_len < y->name_len ? x->name_len : y->name_len);
    return c ? c : (int)x->name_len - (int)y->name_len;
}
static bool b_changes(bsub_t *x, const uint8_t *p, size_t len) {
    static krm_entry_t e[W_ZONES + 1], ch[8192];
    static int of[8192];                         /* the bucket of each change */
    unsigned nch = 0;
    static uint8_t root[KRM_ROOT_MAX], b[KRM_BUCKET_MAX];
    const char *why;
    uint8_t id[48];
    for (size_t at = 0, l; at < len; at += l) {
        CHECK(nch < 8192);
        if ((l = feed_change_get(p + at, len - at, &ch[nch])) == 0) return false;
        of[nch] = krm_bucket_of(ch[nch].name, ch[nch].name_len);
        nch++;
    }
    x->pend = x->root;
    for (unsigned i = 0; i < KRM_BUCKETS; i++) {
        krm_bucket_t k;
        unsigned n = 0;
        bool touched = false;
        CHECK(!krm_root_has(&x->root, i) || krm_bucket_open(&k, i, x->bucket[i], x->bucket_len[i], &why));
        while (krm_root_has(&x->root, i) && krm_bucket_next(&k, &e[n])) n++;
        for (unsigned h = 0; h < nch; h++) {
            const krm_entry_t c = ch[h];
            unsigned j = 0;
            if (of[h] != (int)i) continue;
            touched = true;
            while (j < n && by_name(&e[j], &c) != 0) j++;
            if (c.state != FEED_GONE) e[j] = c, n += j == n;
            else if (j < n) e[j] = e[--n];
        }
        free(x->pend_bucket[i]);
        x->pend_bucket[i] = NULL;
        x->got[i] = false;
        if (!touched) continue;
        qsort(e, n, sizeof(e[0]), by_name);
        size_t bl = 0;
        if (n && (!krm_bucket_encode(i, e, n, b, sizeof(b), &bl, &why) || !krm_bucket_id(b, bl, id))) return false;
        x->pend.used[i >> 3] &= (uint8_t)~(0x80 >> (i & 7));
        memset(x->pend.id[i], 0, 48);
        if (!n) continue;
        krm_root_set(&x->pend, i, id);
        CHECK((x->pend_bucket[i] = malloc(bl)) != NULL);
        memcpy(x->pend_bucket[i], b, x->pend_len[i] = bl);
        x->got[i] = true;
    }
    const size_t rl = krm_root_encode(&x->pend, root);
    return krm_manifest_id(root, rl, id) && memcmp(id, x->oid, 48) == 0;
}

/* END 0: what is it? */
static void b_whole(bsub_t *x) {
    const char *why;
    uint8_t id[48];
    if (x->object == CTL_KCA_CHANGES) {
        x->root_at = g_now.mono;
        CHECK(x->len > 48);
        if (B.no_changes || !x->have || memcmp(x->mem, x->id, 48) != 0) {
            B.no_changes -= B.no_changes > 0;
            return b_done(x, CTL_KCA_LATER);
        }
        x->pending = b_changes(x, x->mem + 48, x->len - 48);
        if (!x->pending) {
            B.changes_wrong++;
            return b_done(x, CTL_KCA_WRONG);
        }
        memcpy(x->pend_id, x->oid, 48);
        x->comes = x->zwhen;
        x->retry = 0;
        x->diffs++;
        return b_done(x, CTL_KCA_TAKEN);
    }
    if (x->object == CTL_KCA_TIMES) {
        ages_t a = { .n = 0 };
        const int r = ages_read(&a, x->mem, x->len, x->begun);
        CHECK(r == 1);
        x->lists++;
        memset(x->marked, 0, sizeof(x->marked));
        for (unsigned z = 0; z < W_ZONES; z++) {
            ctl_when_t w;
            const nm_t n = nm(z);
            if (!ages_find(&a, n.w, n.n, &w)) continue;
            x->marked[z] = true;
            if (x->held[z] && memcmp(x->id_of[z], x->want[z], 48) == 0) x->when[z] = ctl_when_later(x->when[z], w);
        }
        ages_free(&a);
        if (x->came) x->marked[x->came] = true;
        x->came = 0;
        return b_done(x, memcmp(x->oid, x->id, 48) == 0 ? CTL_KCA_TAKEN : CTL_KCA_LATER);
    }
    if (x->object == CTL_KCA_ROOT) {
        x->root_at = g_now.mono;
        CHECK(krm_manifest_id(x->mem, x->len, id) && memcmp(id, x->oid, 48) == 0);           /* (that is what the other side has to see to) */
        if (B.refuse && ctl_is_zero(B.refused, 48)) memcpy(B.refused, id, 48);
        if (B.refuse && memcmp(id, B.refused, 48) == 0) return b_done(x, CTL_KCA_WRONG);
        if (B.roots_later) {
            B.roots_later--;
            return b_done(x, CTL_KCA_LATER);
        }
        CHECK(krm_root_decode(&x->pend, x->mem, x->len, &why));
        memcpy(x->pend_id, id, 48);
        x->comes = x->zwhen;
        x->pending = true;
        for (unsigned i = 0; i < KRM_BUCKETS; i++) {
            free(x->pend_bucket[i]);
            x->pend_bucket[i] = NULL;
            x->got[i] = false;
        }
        x->retry = 0;
        return b_done(x, CTL_KCA_TAKEN);
    }
    bneed_t *const n = x->need;
    b_end(n);
    if (x->object == CTL_KCA_BUCKET) {
        krm_bucket_t b;
        CHECK(krm_bucket_id(x->mem, x->len, id) && memcmp(id, x->oid, 48) == 0 && memcmp(id, n->want, 48) == 0 && krm_bucket_open(&b, (unsigned)n->what, x->mem, x->len, &why));
        x->buckets++;
        if (!x->pending || memcmp(x->pend.id[n->what], id, 48) != 0) return b_done(x, CTL_KCA_LATER);        /* (nobody has a use for it any more) */
        x->got[n->what] = true;
        free(x->pend_bucket[n->what]);
        x->pend_bucket[n->what] = x->mem;
        x->pend_len[n->what] = x->len;
        x->mem = NULL;
        x->cap = 0;
        return b_done(x, CTL_KCA_TAKEN);
    }
    if (x->kind == CTL_KCA_KRD1) {               /* (the other side has seen to it that it is no longer than that, and nothing else) */
        CHECK(x->len >= 100 && x->len <= 1u << 20 && memcmp(x->mem, "KRD1", 4) == 0 && x->held[n->what]);
        if (memcmp(x->mem + 4, x->id_of[n->what], 48) != 0) {
            x->misfits++;
            x->whole[n->what] = true;
            return b_done(x, CTL_KCA_MISFIT);
        }
        memcpy(id, x->mem + 52, 48);
        x->krd1 += memcmp(id, x->oid, 48) == 0;
    } else {
        CHECK(ctl_hash1(C, x->mem, x->len, id) == CTL_OK);
    }
    if (memcmp(id, x->oid, 48) != 0) {
        x->retry = g_now.mono + CTL_SEC;
        B.zones_wrong++;
        return b_done(x, CTL_KCA_WRONG);
    }
    if (B.zones_refused) {
        B.zones_refused--;
        x->retry = g_now.mono + CTL_SEC;
        return b_done(x, CTL_KCA_REFUSED);
    }
    if (!x->listed[n->what]) return b_done(x, CTL_KCA_REFUSED);
    x->when[n->what] = x->held[n->what] && memcmp(x->id_of[n->what], id, 48) == 0 ? ctl_when_later(x->when[n->what], x->zwhen) : x->zwhen;
    x->marked[n->what] = x->zmarked;
    x->whole[n->what] = false;
    x->held[n->what] = true;
    memcpy(x->id_of[n->what], id, 48);
    b_done(x, CTL_KCA_TAKEN);
}

static bool b_quiet;                             /* nothing is asked for in answer to a frame */
static void b_frame(const ctl_kca_t *f) {
    if (f->type == CTL_KCA_HELLO) {
        CHECK(f->version == CTL_KCA_VERSION);
        B.greeted = true;
        return;
    }
    bsub_t *x = NULL;
    if (f->type == CTL_KCA_DATA || f->type == CTL_KCA_END) {
        for (unsigned i = 0; i < W_FEEDS; i++) if (B.s[i].on && B.s[i].token == f->token) x = &B.s[i];
    } else {
        x = b_sub(f->sub);
        CHECK(f->sub <= B.subs);
        if (f->type == CTL_KCA_BEGIN) {
            CHECK(f->token == B.last_token + 1);
            B.last_token = f->token;
        }
    }
    if (!x) {                                    /* a sub that is gone */
        CHECK(B.gone_ok);
        return;
    }
    switch (f->type) {
        case CTL_KCA_BEGIN:
            CHECK(x->token == 0);                /* one at a time */
            x->token = f->token;
            x->done = false;
            x->object = f->object;
            memcpy(x->oid, f->id, 48);
            x->len = 0;
            x->need = NULL;
            CHECK(f->kind == CTL_KCA_WHOLE || f->object == CTL_KCA_ZONE);
            x->kind = f->kind;
            x->begun = w_ms();
            x->zwhen = ctl_when(w_ms(), f->age);
            x->zmarked = f->listed;
            if (f->object == CTL_KCA_TIMES) {
                if (x->over) b_state(x);
                x->came = x->over;
                x->over = 0;
                return;
            }
            if (f->object == CTL_KCA_ROOT || f->object == CTL_KCA_CHANGES) {
                x->roots++;
                if (B.at_begin == 0) return;
                B.at_begin--;
                x->done = true;
                return b_done(x, CTL_KCA_LATER);
            }
            for (unsigned i = 0; i < 4096; i++) if (B.need[i].open && B.need[i].number == f->need) x->need = &B.need[i];
            CHECK(x->need && &B.s[x->need->sub] == x && x->need->object == f->object && !x->need->begun);
            x->need->begun = true;
            if (B.deaf_at_zone && f->object == CTL_KCA_ZONE) B.deaf = true;
            CHECK(f->object == CTL_KCA_ZONE ? nm_no(f->zone, f->zone_len) == x->need->what : memcmp(f->id, x->need->want, 48) == 0);
            return;
        case CTL_KCA_DATA:
            if (x->len + f->len > x->cap) CHECK((x->mem = realloc(x->mem, x->cap = 2 * (x->len + f->len))) != NULL);
            memcpy(x->mem + x->len, f->data, f->len);
            x->len += f->len;
            if (B.enough && x->object == CTL_KCA_ZONE && x->len >= B.enough && !x->done) {
                b_done(x, CTL_KCA_REFUSED);
                x->done = true;
                b_end(x->need);
                x->listed[x->need->what] = false;                         /* (it is not asked for again) */
                x->need = NULL;                  /* (its place can have another need when the END comes) */
                B.early++;
            }
            return;
        case CTL_KCA_END:
            if (f->state == CTL_KCA_BROKEN || x->done) {                  /* (an END 0 can cross the DONE) */
                B.crossed += f->state == CTL_KCA_OK;
                if (x->need && x->need->open) {
                    b_end(x->need);
                    x->broke++;
                }
                x->retry = x->done ? x->retry : g_now.mono + CTL_SEC;
            } else {
                b_whole(x);
            }
            x->token = 0;
            break;
        case CTL_KCA_NOT_THERE: {
            bneed_t *n = NULL;
            for (unsigned i = 0; i < 4096; i++) if (B.need[i].open && B.need[i].number == f->need) n = &B.need[i];
            CHECK(n && !n->begun && &B.s[n->sub] == x);
            b_end(n);
            x->not_there++;
            x->retry = g_now.mono + CTL_SEC;
            break;
        }
        case CTL_KCA_FRESH:
            x->fresh++;
            x->fresh_at = g_now.mono;
            memcpy(x->fresh_id, f->id, 48);
            if (!x->have || memcmp(x->id, f->id, 48) != 0) return;
            x->zwhen = ctl_when_marked(w_ms(), w_ms(), f->age, f->mark, CTL_MARK32);
            x->known = x->heard ? ctl_when_later(x->known, x->zwhen) : x->zwhen;         /* (a manifest that is new here can have been confirmed earlier) */
            x->heard = true;
            for (unsigned z = 0; z < W_ZONES; z++) if (x->held[z] && x->listed[z] && !x->marked[z] && memcmp(x->id_of[z], x->want[z], 48) == 0) x->when[z] = ctl_when_later(x->when[z], x->known);
            return;
        default:
            x->links++;
            x->moves += x->link_up != f->up && x->link_state >= 0;
            if (!f->state) snprintf(x->no_text, sizeof(x->no_text), "%.*s", (int)f->len, (const char *)f->data);
            x->link_up = f->up;
            x->link_state = f->state;
            snprintf(x->link_text, sizeof(x->link_text), "%.*s", (int)f->len, (const char *)f->data);
            return;
    }
    if (!b_quiet) b_want(x);
}
static void b_turn(void) {
    static uint8_t t[CTL_KCA_MAX];
    for (int k = 0; k < 64 && !B.deaf; k++) {
        if (B.nin < sizeof(t)) {
            const ssize_t n = read(B.rd, B.in + B.nin, 2 * sizeof(t) - B.nin);
            if (n > 0) B.nin += (size_t)n, g_moved++;
            if (n <= 0 && B.nin == 0) break;
        }
        ctl_kca_t f;
        size_t used = 0;
        for (int n; (n = ctl_kca_next(B.in + used, B.nin - used, CTL_KCA_DAEMON, !B.greeted, &f)) != 0; used += (size_t)n) {
            CHECK(n > 0);
            b_frame(&f);
        }
        memmove(B.in, B.in + used, B.nin - used);
        B.nin -= used;
        if (!used) break;
    }
    for (unsigned i = 0; i < W_FEEDS; i++) if (B.s[i].on && !b_quiet) b_want(&B.s[i]);
    b_write();
}

/* === the one that is tested ========================================================================================================================================= */

static ctrl_subs_t *R;
static int g_dir, g_ups, g_fd[64], g_nfd;       /* its state directory; the manager's end of the socket pair; the sockets that it has */

static void r_watch(void *arg, int fd) {
    CHECK(arg == &B);
    for (int i = 0; i < g_nfd; i++) if (g_fd[i] == fd) return;
    CHECK(g_nfd < 64);
    g_fd[g_nfd++] = fd;
}
/* the manager: a socket to this upstream, or none any more */
static void m_socket(wup_t *u, bool there) {
    static uint16_t port = 40000;
    ctl_upmsg_t m = { .gone = !there, .to = u->addr };
    uint8_t b[CTL_UPMSG_LEN];
    union { struct cmsghdr h; char room[CMSG_SPACE(sizeof(int))]; } c;
    struct iovec v = { b, sizeof(b) };
    struct msghdr h = { .msg_iov = &v, .msg_iovlen = 1 };
    int p[2] = { -1, -1 }, size = 1 << 20;
    ctl_upmsg_put(b, &m);
    if (there) {
        CHECK(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, p) == 0);
        for (int i = 0; i < 2; i++) CHECK(setsockopt(p[i], SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)) == 0 && setsockopt(p[i], SOL_SOCKET, SO_RCVBUF, &size, sizeof(size)) == 0);
        memset(&c, 0, sizeof(c));
        h.msg_control = &c;
        h.msg_controllen = sizeof(c);
        c.h.cmsg_len = CMSG_LEN(sizeof(int));
        c.h.cmsg_level = SOL_SOCKET;
        c.h.cmsg_type = SCM_RIGHTS;
        memcpy(CMSG_DATA(&c.h), &p[0], sizeof(int));
    }
    CHECK(sendmsg(g_ups, &h, 0) == sizeof(b));
    if (p[0] >= 0) close(p[0]);
    if (u->sock >= 0) close(u->sock);
    u->sock = p[1];
    u->client = (ctl_addr_t){ .family = 4, .addr = { 198, 51, 100, 7 }, .port = ++port };
}

static void r_start(void) {
    int a[2], b[2], p[2];
    CHECK(pipe2(a, O_NONBLOCK) == 0 && pipe2(b, O_NONBLOCK) == 0 && socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, p) == 0);
    R = ctrl_subs_open(C, g_dir, a[0], b[1], p[1], r_watch, &B);
    CHECK(R);
    B.wr = a[1];
    B.rd = b[0];
    g_ups = p[0];
    g_nfd = 0;
}
/* Both ends of the connection begin again; what the server holds stays */
static void b_begin(void) {
    uint8_t h[32];
    B.greeted = false;
    B.nin = B.nout = 0;
    B.last_token = 0;
    memset(B.need, 0, sizeof(B.need));
    for (unsigned i = 0; i < W_FEEDS; i++) {
        B.s[i].nopen = 0;
        memset(B.s[i].zone_open, 0, sizeof(B.s[i].zone_open));
        memset(B.s[i].bucket_open, 0, sizeof(B.s[i].bucket_open));
    }
    b_put(h, ctl_kca_put_hello(h));
    b_list();
    for (unsigned i = 0; i < W_FEEDS; i++) {
        bsub_t *const x = &B.s[i];
        if (!x->on) continue;
        x->token = 0;
        x->pending = false;
        x->retry = 0;
        b_state(x);
    }
}
static void r_stop(void) {
    const int in = R->in, out = R->out, ups = R->ups;
    ctrl_subs_free(R);
    R = NULL;
    close(in);
    close(out);
    close(ups);
    close(B.rd);
    close(B.wr);
    close(g_ups);
}

/* === time ================================================================================================================================================================== */

static uint64_t g_next;
static void sooner(uint64_t t) { if (t < g_next) g_next = t; }

static void r_turn(void) {
    ctrl_subs_read(R);
    CHECK(ctrl_subs_sockets(R, g_now));
    for (int i = 0; i < g_nfd; i++) (void)ctrl_subs_dgram(R, g_fd[i], g_now);
    sooner(ctrl_subs_turn(R, g_now));
}
/* what has been sent goes on its way, and what is due arrives */
static void net_turn(void) {
    uint8_t d[CTL_DGRAM_MAX + 1];
    for (int i = 0; i < W_UPS; i++) {
        ssize_t n;
        while (U[i].sock >= 0 && (n = recv(U[i].sock, d, sizeof(d), MSG_DONTWAIT)) > 0) {
            CHECK(n <= CTL_DGRAM_MAX);
            g_moved++;
            if (!U[i].cut) net_put(i, true, d, (size_t)n);
        }
    }
    while (g_qn && g_q[g_qh].at <= g_now.mono) {
        const pkt_t *const p = &g_q[g_qh];
        wup_t *const u = &U[p->up];
        g_moved++;
        if (p->to_server && u->up) ctl_resp_datagram(u->r, g_now, &u->client, &u->addr, p->d, p->len);
        if (!p->to_server && u->sock >= 0) (void)!send(u->sock, p->d, p->len, MSG_DONTWAIT);
        g_qh = (g_qh + 1) % W_QUEUE;
        g_qn--;
    }
    if (g_qn) sooner(g_q[g_qh].at);
}

static void (*g_hook)(void);                     /* after each round */
static uint64_t g_turns;
/* everybody has a turn, again and again, until nothing goes on any more; then the clock moves to the next time that somebody waits for, or by us */
static void run(uint64_t us) {
    const uint64_t end = g_now.mono + us;
    while (g_now.mono < end) {
        for (unsigned rounds = 0, idle = 0;; rounds++) {
            const uint64_t before = g_moved;
            CHECK(rounds < 200000);
            g_next = end;
            if (R) r_turn();
            g_turns++;
            for (int i = 0; i < W_UPS; i++) if (U[i].r) sooner(u_turn(&U[i]));
            if (R) b_turn();
            net_turn();
            if (g_hook) g_hook();
            if (g_moved != before) continue;
            if (g_next > g_now.mono) break;
            if (++idle < 4) continue;
            g_next = g_now.mono + 100;           /* somebody wants the next turn at once, and nothing moves: time has to */
            break;
        }
        for (unsigned i = 0; i < W_FEEDS; i++) if (B.s[i].on && B.s[i].retry > g_now.mono) sooner(B.s[i].retry);
        for (unsigned i = 0; i < W_FEEDS; i++) if (B.s[i].on && B.s[i].pending && B.s[i].turn > g_now.mono) sooner(B.s[i].turn);
        const uint64_t step = g_next < end ? g_next - g_now.mono : end - g_now.mono;
        g_now.mono += step;
        g_now.wall += step;
    }
}

/* === a test ================================================================================================================================================================= */

static void file_put(int dir, const char *name, const void *p, size_t n) { CHECK(st_write(dir, name, p, n) == CTL_OK); }

static void profile_make(const wup_t *u, profile_t *p) {
    ctl_sigkey_t k;
    CHECK(ctl_sig_from_seed(C, u->seed, &k) == CTL_OK);
    memset(p, 0, sizeof(*p));
    snprintf(p->name, sizeof(p->name), "%s", u->name);
    p->addr = u->addr;
    memcpy(p->pk, k.pk, sizeof(p->pk));
    memcpy(p->locator, u->loc, sizeof(p->locator));
    memcpy(p->key_fpr, g_me.h, sizeof(p->key_fpr));
    p->approved = true;
    ctl_sig_free(&k);
}
static void profile_store_to(const profile_t *p) {
    cj_out_t o;
    char path[260];
    snprintf(path, sizeof(path), "%s/me/servers", g_top);
    const int d = open(path, O_RDONLY | O_DIRECTORY);
    cj_out_init(&o, PROFILE_MAX);
    profile_put(p, &o);
    CHECK(d >= 0 && !o.bad);
    file_put(d, p->name, o.p, o.len);
    cj_out_free(&o);
    close(d);
}

static int gone_one(const char *path, const struct stat *st, int type, struct FTW *f) {
    (void)st;
    (void)f;
    return type == FTW_DP ? rmdir(path) : unlink(path);
}
static void all_gone(void) { (void)nftw(g_top, gone_one, 16, FTW_DEPTH | FTW_PHYS); }

/* n upstreams that know the one that is tested, and that it knows; none of them runs */
static void world(unsigned n) {
    static bool first = true;
    char path[260];
    if (first) {
        t_template(g_top, sizeof(g_top), "ctrl_sub");
        CHECK(mkdtemp(g_top) && atexit(all_gone) == 0 && ctl_crypto_new(&C) != CTL_ERR);
        signal(SIGPIPE, SIG_IGN);
        t_fake_pq = true;
        first = false;
        snprintf(path, sizeof(path), "%s/me", g_top);
        CHECK(mkdir(path, 0700) == 0 && (g_dir = open(path, O_RDONLY | O_DIRECTORY)) >= 0 && mkdirat(g_dir, "servers", 0700) == 0);
        g_now = (ctl_now_t){ 1000 * CTL_SEC, 1800000000ULL * CTL_SEC };
        for (int i = 0; i < W_UPS; i++) {
            wup_t *const u = &U[i];
            snprintf(u->dir, sizeof(u->dir), "%s/u%d", g_top, i);
            CHECK(mkdir(u->dir, 0700) == 0 && (u->dirfd = open(u->dir, O_RDONLY | O_DIRECTORY)) >= 0 && (u->f = calloc(W_FEEDS, sizeof(*u->f))) != NULL);
        }
    }
    g_now.mono += 200 * CTL_SEC;
    g_now.wall += 200 * CTL_SEC;
    t_fill(g_seed, sizeof(g_seed));
    ctl_sig_free(&g_me);
    CHECK(ctl_sig_from_seed(C, g_seed, &g_me) == CTL_OK);
    uint8_t k[ST_KEY_LEN];
    CHECK(st_key_put(C, k, ST_CLIENT_KEY, g_seed, NULL) == CTL_OK);
    file_put(g_dir, "client.key", k, sizeof(k));
    memset(&B, 0, sizeof(B));
    CHECK((B.in = malloc(2 * CTL_KCA_MAX)) != NULL);
    w_full = NULL;
    g_changes = false;
    g_loss = 0;
    g_delay = 1000;
    g_qn = 0;
    b_quiet = false;
    g_hook = NULL;
    r_start();
    for (unsigned i = 0; i < W_UPS; i++) {
        wup_t *const u = &U[i];
        wfeed_t *const f = u->f;
        const int d = u->dirfd;
        char dir[220];
        memcpy(dir, u->dir, sizeof(dir));
        memset(f, 0, W_FEEDS * sizeof(*f));
        memset(u, 0, sizeof(*u));
        memcpy(u->dir, dir, sizeof(dir));
        u->no = (int)i;
        u->f = f;
        u->dirfd = d;
        u->sock = -1;
        snprintf(u->name, sizeof(u->name), "ns%u", i + 1);
        u->addr = (ctl_addr_t){ .family = i == 3 ? 6 : 4, .addr = { 192, 0, 2, (uint8_t)(i + 1) }, .port = 954 };
        t_fill(u->seed, sizeof(u->seed));
        t_fill(u->loc, sizeof(u->loc));
        if (i >= n) continue;
        profile_t p;
        profile_make(u, &p);
        profile_store_to(&p);
        m_socket(u, true);
    }
}
static void world_end(void) {
    for (int i = 0; i < W_UPS; i++) {
        u_stop(&U[i]);
        if (U[i].sock >= 0) close(U[i].sock);
        U[i].sock = -1;
    }
    if (R) r_stop();
    for (unsigned i = 0; i < W_FEEDS; i++) if (B.s[i].on) b_forget(&B.s[i]);
    free(B.in);
    free(B.out);
    B.in = B.out = NULL;
}

/* does the sub have exactly the zones that this upstream has? */
static bool same(const bsub_t *x, const wup_t *u, unsigned feed) {
    for (unsigned i = 0; i < W_ZONES; i++) {
        const wz_t *const z = &u->f[feed].z[i];
        if (z->bad) continue;
        if (z->there != x->held[i] || (z->there && memcmp(z->id, x->id_of[i], 48) != 0)) return false;
    }
    return true;
}
static bool r_goes_on(void) {
    const char *why;
    if (!ctrl_subs_over(R, &why)) return true;
    fprintf(stderr, "it has ended: %s\n", why ? why : "-");
    return false;
}
/* where everything is: for whoever looks why a test fails */
static void dump(void) {
    for (unsigned i = 0; i < PEERS; i++) {
        const peer_t *const p = &R->peer[i];
        if (p->u) fprintf(stderr, "  peer %u: session %d, heads %u, plans %u, fetches %u, \"%s\"\n", i, conn_of(p) != NULL, p->heads, p->plans, p->fetches, ctrl_up_why(p->u));
    }
    for (unsigned i = 0; i < R->nsub; i++) {
        const sub_t *const x = R->sub[i];
        fprintf(stderr, "  sub %u \"%s\"%s: upstream %u of %u, stated %d, head %d (at %lld), root %d (fetch %d), needs %u (not there %u, buckets %u, zones %u), plan %d of %u at %lld, batch %d at %u (over %d, gave %d), zone %d, out %d, quiet %.1f s, \"%s\"\n",
                x->number, x->feed, x->gone ? " gone" : "", x->cur, x->nup, x->stated, x->head.at != NULL, (long long)(x->head_at - R->now.mono) / 1000, x->root_is, x->root.f.state, x->nneeds, x->not_there, x->open[CTL_KCA_BUCKET],
                x->open[CTL_KCA_ZONE], x->plan.at != NULL, x->nplanned, (long long)(x->plan_at - R->now.mono) / 1000, x->batch.state, x->batch_at, x->batch_over, x->batch_gave, x->zone_is, x->out.state, (double)x->quiet / 1e6, x->trouble);
        for (int k = 0; k < FETCHES; k++) if (x->bucket_need[k]) fprintf(stderr, "    bucket %d: fetch %d, whole %d\n", k, x->bucket[k].f.state, x->bucket[k].whole);
    }
    for (unsigned i = 0; i < W_FEEDS; i++) {
        const bsub_t *const x = &B.s[i];
        if (x->on) fprintf(stderr, "  server %u: manifest %d, pending %d, needs open %u, token %llu, fresh %u, link %d %d \"%s\", roots %u, buckets %u, taken %u, broke %u, not there %u, deleted %u\n", x->number, x->have, x->pending,
                           x->nopen, (unsigned long long)x->token, x->fresh, x->link_up, x->link_state, x->link_text, x->roots, x->buckets, x->taken, x->broke, x->not_there, x->deleted);
    }
    for (int i = 0; i < W_UPS; i++) if (U[i].up) fprintf(stderr, "  upstream %d: sessions %u, rpcs %llu, gets %llu, handshakes %llu\n", i, ctl_sesstab_count(&U[i].r->sess, -1, 0), (unsigned long long)U[i].rpcs, (unsigned long long)U[i].gets, (unsigned long long)U[i].r->handshakes);
}
/* until they are the same, at most so long */
static bool until_same(const bsub_t *x, const wup_t *u, unsigned feed, uint64_t us) {
    const uint64_t end = g_now.mono + us;
    while (!same(x, u, feed) && g_now.mono < end && r_goes_on()) run(20 * CTL_MSEC);
    if (!same(x, u, feed)) dump();
    return same(x, u, feed);
}

#endif
