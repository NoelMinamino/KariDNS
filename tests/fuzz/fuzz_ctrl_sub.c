/*
 * fuzz_ctrl_sub.c - libFuzzer harness for the zones that karidns-ctrl takes from other servers (src/ctrld/ctrl_sub.c, ctrl_obj.c; docs/kdctl1-spec.md 13.5, 14.11), between a server that has been
 * taken over and upstreams that answer anything.  The sessions are not there: what a request is answered, what a transfer brings and when a session ends says the input.
 *
 * The input is a list of steps.  Whatever comes: the frames that go to the server keep the rules of KCA1 (one object of a feed at a time, every need ends once, a manifest and a bucket only with the
 * content of their id), a plan is in the order of KRM1, no more is asked of an upstream than a peer may, and a server that keeps the rules is never told that it does not.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../../src/ctrld/ctrl_ages.h"
#include "../../src/ctrld/ctrl_up.h"
#include "../../src/ctrld/ctrl_obj.h"
#include "../../src/ctl/ctl_bulk.h"
#include "../../src/ctl/ctl_kca.h"
#include "../../src/ctl/ctl_rpc.h"
#include "../../src/lib/dns_krm.h"

#define MUST(c) do { if (!(c)) { fprintf(stderr, "line %d: %s\n", __LINE__, #c); abort(); } } while (0)

static ctl_crypto_t *C;
static const uint8_t *D;
static size_t N;
static uint8_t next(void) { return N ? (N--, *D++) : 0; }

/* --- the sessions ------------------------------------------------------------------------------------------------------------------------------------------------ */

struct ctrl_up {
    const ctrl_ups_t *e;
    char name[CTL_NAME_LEN];
    ctl_addr_t addr;
    bool up;
    ctl_conn_t *conn;                            /* (only its address is used) */
};
static ctrl_up_t *g_up[64];
static bool g_down;                              /* the next ones have no session */

void ctrl_ups_open(ctrl_ups_t *e, ctl_crypto_t *c, int dir) { *e = (ctrl_ups_t){ .c = c, .dir = dir }; }
void ctrl_ups_close(ctrl_ups_t *e) { (void)e; }
ctrl_up_t *ctrl_up_new(const ctrl_ups_t *e, const char *profile, const ctl_addr_t *addr) {
    unsigned i = 0;
    while (g_up[i]) MUST(++i < 64);
    ctrl_up_t *const u = calloc(1, sizeof(*u));
    MUST(u && (u->conn = malloc(1)) != NULL);
    u->e = e;
    u->addr = *addr;
    u->up = !g_down;
    snprintf(u->name, sizeof(u->name), "%s", profile);
    return g_up[i] = u;
}
bool ctrl_up_is(const ctrl_up_t *u, const char *profile, const ctl_addr_t *addr) { return ctl_addr_eq(&u->addr, addr) && (!profile || strcmp(profile, u->name) == 0); }
void ctrl_up_socket(ctrl_up_t *u, int fd, uint64_t mono) { (void)u; (void)fd; (void)mono; }
void ctrl_up_datagram(ctrl_up_t *u, ctl_now_t now, const uint8_t *d, size_t len) { (void)u; (void)now; (void)d; (void)len; }
void ctrl_up_turn(ctrl_up_t *u, ctl_now_t now) { (void)u; (void)now; }
uint64_t ctrl_up_flush(ctrl_up_t *u, uint64_t mono) { (void)u; (void)mono; return UINT64_MAX; }
ctl_conn_t *ctrl_up_conn(ctrl_up_t *u) { return u->up ? u->conn : NULL; }
bool ctrl_up_alive(const ctrl_up_t *u, uint64_t mono) { (void)mono; return u->up; }
const char *ctrl_up_why(const ctrl_up_t *u) { return u->up ? "" : "no answer"; }

/* --- requests ----------------------------------------------------------------------------------------------------------------------------------------------------- */

#define ASKS 256
static struct ask_ { ctl_conn_t *c; uint32_t stream; uint16_t op; uint8_t id[CTL_REQID_LEN]; uint8_t *tlv; size_t len; bool answered, failed; uint16_t status; uint8_t *body; size_t blen; bool more; } g_ask[ASKS];
static uint32_t g_streams;
static bool g_no_stream;
static void ask_end(struct ask_ *a) {
    free(a->tlv);
    free(a->body);
    memset(a, 0, sizeof(*a));
}
static struct ask_ *ask_at(const ctl_conn_t *c, uint32_t stream) {
    for (unsigned i = 0; i < ASKS; i++) if (g_ask[i].c && g_ask[i].c == c && g_ask[i].stream == stream) return &g_ask[i];
    return NULL;
}
static size_t name_len(const uint8_t *p, size_t n) {
    size_t i = 0;
    while (i < n && p[i]) i += 1u + p[i];
    MUST(i < n);
    return i + 1;
}
static int f_send(ctl_conn_t *c, uint64_t mono, uint16_t op, const uint8_t id[CTL_REQID_LEN], uint32_t ms, const uint8_t *tlv, size_t len, uint32_t *stream) {
    unsigned i = 0, waits = 0, plans = 0, all = 0, many = 0;             /* plans: others than this one */
    ctl_tlv_t t;
    (void)mono;
    MUST(c && ctl_tlv_check(tlv, len) == CTL_OK && len <= CTL_RPC_REQ_MAX - CTL_ENV_LEN && ms >= CTL_DEADLINE_MIN && ms <= CTL_DEADLINE_MAX && ctl_tlv_find(tlv, len, CTL_T_FEED, &t));
    if (g_no_stream) return CTL_ERR_BUSY;
    for (unsigned k = 0; k < ASKS; k++) {
        if (g_ask[k].c != c) continue;
        waits += g_ask[k].op == CTL_OP_REPL_HEAD && ctl_tlv_find(g_ask[k].tlv, g_ask[k].len, CTL_T_WAIT, &t) && ctl_get32(t.val);
        many += g_ask[k].op == CTL_OP_REPL_BUCKETS;
        plans += g_ask[k].op == CTL_OP_REPL_PLAN && (++all, g_ask[k].len != len || memcmp(g_ask[k].tlv, tlv, len) != 0);
    }
    if (op == CTL_OP_REPL_HEAD) MUST(ctl_tlv_find(tlv, len, CTL_T_WAIT, &t) && ctl_get32(t.val) <= 30000 && (waits < 6 || ctl_get32(t.val) == 0));
    else if (op == CTL_OP_REPL_BUCKETS) MUST(many < 2 && ctl_tlv_find(tlv, len, CTL_T_BUCKETS, &t) && t.len && t.len % 48 == 0 && t.len <= 128 * 48);
    else if (op == CTL_OP_REPL_EXPIRE) MUST(ctl_tlv_find(tlv, len, CTL_T_TIMES, &t) && !ctl_is_zero(t.val, 8) && (!ctl_tlv_find(tlv, len, CTL_T_CURSOR, &t) || ctl_zone_name_ok(t.val, t.len)));
    else if (op == CTL_OP_REPL_CHANGES) MUST(ctl_tlv_find(tlv, len, CTL_T_MANIFEST, &t) && !ctl_is_zero(t.val, 48));
    else MUST(op == CTL_OP_REPL_PLAN && plans == 0 && all <= 1 && ctl_tlv_find(tlv, len, CTL_T_ZONES, &t) && t.len);
    const uint8_t *last = NULL;
    size_t last_len = 0, zones = 0;
    for (size_t at = 0, n; op == CTL_OP_REPL_PLAN && at < t.len; at += n + 96) {
        n = name_len(t.val + at, t.len - at);
        MUST(t.len - at >= n + 96 && ++zones <= 500);
        const int o = last ? memcmp(last, t.val + at, last_len < n ? last_len : n) : -1;
        MUST(o < 0 || (o == 0 && last_len < n));
        last = t.val + at;
        last_len = n;
    }
    while (g_ask[i].c) MUST(++i < ASKS);
    g_ask[i] = (struct ask_){ .c = c, .stream = *stream = ++g_streams, .op = op, .len = len, .tlv = malloc(len) };
    MUST(g_ask[i].tlv);
    memcpy(g_ask[i].tlv, tlv, len);
    memcpy(g_ask[i].id, id, CTL_REQID_LEN);
    return CTL_OK;
}
static int f_recv(ctl_conn_t *c, uint32_t stream, ctl_env_t *e, const uint8_t **body, uint16_t *status) {
    struct ask_ *const a = ask_at(c, stream);
    MUST(a);
    *status = a->status;
    if (a->failed) return CTL_ERR;
    if (!a->answered) return 0;
    *e = (ctl_env_t){ .kind = CTL_RPC_RESPONSE, .op = a->op, .status = a->status, .body_len = (uint32_t)a->blen, .flags = a->more ? CTL_RPC_MORE : 0 };
    memcpy(e->request_id, a->id, CTL_REQID_LEN);
    *body = a->body;
    return 1;
}
static void f_recv_done(ctl_conn_t *c, uint32_t stream, const ctl_env_t *e) {
    struct ask_ *const a = ask_at(c, stream);
    MUST(a && a->answered && e->body_len == a->blen);
    ask_end(a);
}

/* --- objects and transfers ------------------------------------------------------------------------------------------------------------------------------------------- */

#define OBJS 24
static struct { uint16_t type; uint8_t id[48]; uint8_t *p, *raw; size_t n, nraw; } g_obj[OBJS];      /* raw: as it is unpacked */
static unsigned g_nobj;                          /* that there were: the last OBJS of them are there */
static unsigned g_flow;                          /* chunks that may arrive */
#define XFERS 128
static struct { ctl_bulk_t *b; const ctl_conn_t *c; int obj; uint32_t chunk; uint16_t type; uint8_t id[48]; ctl_bulk_io_t io; } g_x[XFERS];

static int obj_find(uint16_t type, const uint8_t *id) {
    for (int i = 0; i < OBJS; i++) if (g_obj[i].p && g_obj[i].type == type && memcmp(g_obj[i].id, id, 48) == 0) return i;
    return -1;
}
/* the content is packed, and damaged if the input says so */
static const uint8_t *obj_make(uint16_t type, const uint8_t *c, size_t n) {
    const unsigned i = g_nobj++ % OBJS;
    const uint8_t how = next();
    uLongf z = compressBound((uLong)n);
    for (int x = 0; x < XFERS; x++) if (g_x[x].b && g_x[x].obj == (int)i) g_x[x].obj = -1;
    free(g_obj[i].p);
    free(g_obj[i].raw);
    MUST((g_obj[i].raw = malloc(n + 1)) != NULL);
    memcpy(g_obj[i].raw, c, g_obj[i].nraw = n);
    g_obj[i].type = type;
    MUST((g_obj[i].p = malloc(OBJ_HDR + z + n + 1)) != NULL);
    memcpy(g_obj[i].p, "KRO1", 4);
    ctl_put16(g_obj[i].p + 4, type);
    g_obj[i].p[6] = how & 1;
    g_obj[i].p[7] = 0;
    if (how & 1) MUST(compress2(g_obj[i].p + OBJ_HDR, &z, c, (uLong)n, 1) == Z_OK);
    else memcpy(g_obj[i].p + OBJ_HDR, c, z = n);
    g_obj[i].n = OBJ_HDR + z;
    MUST(type == REPL_OBJ_ROOT ? krm_manifest_id(c, n, g_obj[i].id) : type == REPL_OBJ_BUCKET ? krm_bucket_id(c, n, g_obj[i].id) : ctl_hash1(C, c, n, g_obj[i].id) == CTL_OK);
    if ((how & 0x0e) == 2) g_obj[i].p[(next() * 256u + next()) % g_obj[i].n] ^= (uint8_t)(1 + next());
    if ((how & 0x0e) == 4) g_obj[i].n -= next() % g_obj[i].n;
    if ((how & 0x0e) == 6) g_obj[i].id[0] ^= 1;
    return g_obj[i].id;
}

static int f_get_on(ctl_bulk_t *b, ctl_crypto_t *c, ctl_conn_t *conn, uint64_t mono, const ctl_bulk_desc_t *want, ctl_bulk_kept_t *k, uint64_t max, const ctl_bulk_io_t *io) {
    unsigned i = 0, n = 0;
    (void)c;
    (void)mono;
    MUST(conn && want->chunk_size == 65536 && want->object_type >= 1 && want->object_type <= 3 && max <= 512ull << 20);
    if (g_no_stream) return CTL_ERR_BUSY;
    for (unsigned x = 0; x < XFERS; x++) n += g_x[x].b && g_x[x].c == conn;
    MUST(n < 2);
    while (g_x[i].b) MUST(++i < XFERS);
    memset(b, 0, sizeof(*b));
    b->conn = conn;
    b->stream = ++g_streams;
    b->hashed = k->have;
    b->d.chunk_size = k->have ? k->d.chunk_size : 16384u << next() % 3;
    memset(k, 0, sizeof(*k));
    g_x[i].b = b;
    g_x[i].c = conn;
    g_x[i].obj = obj_find(want->object_type, want->object_id);
    g_x[i].io = *io;
    if (g_x[i].obj >= 0) b->d.total_len = g_obj[g_x[i].obj].n;
    if (b->d.total_len > max) g_x[i].obj = -1;
    return CTL_OK;
}
static int x_of(const ctl_bulk_t *b) {
    int i = 0;
    while (g_x[i].b != b) MUST(++i < XFERS);
    return i;
}
static ctl_bulk_result_t f_pump(ctl_bulk_t *b, uint64_t mono) {
    const int i = x_of(b);
    (void)mono;
    if (b->result != CTL_BULK_RUNNING) return b->result;
    if (g_x[i].obj < 0) {                        /* it is not there (any more) */
        b->status = CTL_ST_NOT_FOUND;
        return b->result = CTL_BULK_ABORTED;
    }
    const uint8_t *const p = g_obj[g_x[i].obj].p;
    for (;;) {
        const uint64_t at = b->hashed * b->d.chunk_size;
        if (at >= b->d.total_len) return b->result = CTL_BULK_COMPLETE;
        if (!g_flow && !b->held) return b->result;                       /* (one that is held has arrived already) */
        const uint32_t n = b->d.total_len - at < b->d.chunk_size ? (uint32_t)(b->d.total_len - at) : b->d.chunk_size;
        const int r = g_x[i].io.write(g_x[i].io.arg, at, p + at, n);
        b->held = r == CTL_ERR_AGAIN ? n : 0;
        if (r == CTL_ERR_AGAIN) return b->result;
        MUST(r == CTL_OK);
        b->hashed++;
        g_flow -= g_flow > 0;
    }
}
static void f_keep(ctl_bulk_t *b, ctl_bulk_kept_t *k) {
    memset(k, 0, sizeof(*k));
    if (b->result != CTL_BULK_COMPLETE) *k = (ctl_bulk_kept_t){ .have = b->hashed, .d = b->d };
}
static void f_free(ctl_bulk_t *b) { g_x[x_of(b)].b = NULL; }
static void f_kept_free(ctl_bulk_kept_t *k) { memset(k, 0, sizeof(*k)); }
static ctl_stream_t *f_find(ctl_conn_t *c, uint32_t stream) {            /* (it is not wanted any more: that is all that this is asked for) */
    struct ask_ *const a = ask_at(c, stream);
    if (a) ask_end(a);
    return NULL;
}

/* --- the pipes: the server --------------------------------------------------------------------------------------------------------------------------------------------- */

static uint8_t g_in[300000];
static size_t g_nin;
static bool g_eof, g_full;
static uint8_t g_out[2 * CTL_KCA_MAX];
static size_t g_nout;
static bool g_hello, g_raw;                      /* raw: the server has said something that is no frame, or has broken a rule */

#define SUBS 64
#define NEEDS 1200
static struct { uint32_t number; bool on; uint64_t token; uint8_t object, id[48]; uint8_t *mem; size_t len; int need; bool done, ended; } g_sub[SUBS];        /* done: the DONE was said; ended: the END 0 has come */
static struct { uint32_t number; int sub; bool open, begun; uint8_t object; } g_need[NEEDS];
static uint32_t g_nsub, g_nneed;
static uint64_t g_token;

static void took(const ctl_kca_t *f) {
    int s = 0;
    if (f->type == CTL_KCA_HELLO) return;
    if (f->type == CTL_KCA_DATA || f->type == CTL_KCA_END) while (s < SUBS && g_sub[s].token != f->token) s++;
    else while (s < SUBS && g_sub[s].number != f->sub) s++;
    MUST(s < SUBS && (f->type != CTL_KCA_BEGIN || (f->token == ++g_token && (g_sub[s].token == 0 || !g_sub[s].on))));
    if (!g_sub[s].on) {                          /* a feed that is gone: nothing of it counts */
        g_sub[s].token = f->type == CTL_KCA_END ? 0 : f->type == CTL_KCA_BEGIN ? f->token : g_sub[s].token;
        return;
    }
    switch (f->type) {
        case CTL_KCA_BEGIN:
            g_sub[s].token = f->token;
            g_sub[s].object = f->object;
            g_sub[s].len = 0;
            g_sub[s].need = -1;
            g_sub[s].done = g_sub[s].ended = false;
            memcpy(g_sub[s].id, f->id, 48);
            if (!f->need) return;
            for (int i = 0; i < NEEDS; i++) if (g_need[i].open && g_need[i].number == f->need && g_need[i].sub == s) g_sub[s].need = i;
            MUST(g_sub[s].need >= 0 && !g_need[g_sub[s].need].begun && g_need[g_sub[s].need].object == f->object);
            g_need[g_sub[s].need].begun = true;
            return;
        case CTL_KCA_DATA:
            MUST(g_sub[s].object != CTL_KCA_ROOT || g_sub[s].len + f->len <= KRM_ROOT_MAX);
            MUST(g_sub[s].object != CTL_KCA_CHANGES || g_sub[s].len + f->len <= 48 + 65536);
            if (g_sub[s].object == CTL_KCA_ZONE) return;
            MUST((g_sub[s].mem = realloc(g_sub[s].mem, g_sub[s].len + f->len)) != NULL);
            memcpy(g_sub[s].mem + g_sub[s].len, f->data, f->len);
            g_sub[s].len += f->len;
            return;
        case CTL_KCA_END: {
            uint8_t id[48];
            if (f->state == CTL_KCA_OK && g_sub[s].object == CTL_KCA_CHANGES) MUST(g_sub[s].len > 48 && !ctl_is_zero(g_sub[s].mem, 48));        /* (what they say the server finds out) */
            else if (f->state == CTL_KCA_OK && g_sub[s].object == CTL_KCA_TIMES) {
                ages_t a = { .n = 0 };
                MUST(ages_read(&a, g_sub[s].mem, g_sub[s].len, 0) == 1 && !ctl_is_zero(g_sub[s].id, 48));
                ages_free(&a);
            }
            else if (f->state == CTL_KCA_OK && g_sub[s].object != CTL_KCA_ZONE)
                MUST((g_sub[s].object == CTL_KCA_ROOT ? krm_manifest_id(g_sub[s].mem, g_sub[s].len, id) : krm_bucket_id(g_sub[s].mem, g_sub[s].len, id)) && memcmp(id, g_sub[s].id, 48) == 0);
            if (f->state == CTL_KCA_OK && !g_sub[s].done) {
                g_sub[s].ended = true;           /* until the DONE */
                return;
            }
            if (g_sub[s].need >= 0) g_need[g_sub[s].need].open = false;
            g_sub[s].token = 0;
            return;
        }
        case CTL_KCA_NOT_THERE: {
            int i = 0;
            while (i < NEEDS && !(g_need[i].open && g_need[i].number == f->need && g_need[i].sub == s && !g_need[i].begun)) i++;
            MUST(i < NEEDS);
            g_need[i].open = false;
            return;
        }
        default: return;
    }
}
static ssize_t f_read(int fd, void *p, size_t n) {
    MUST(fd == 3 && n > 0);
    if (g_nin == 0) { if (g_eof) return 0; errno = EAGAIN; return -1; }
    if (n > g_nin) n = g_nin;
    memcpy(p, g_in, n);
    memmove(g_in, g_in + n, g_nin - n);
    g_nin -= n;
    return (ssize_t)n;
}
static ssize_t f_write(int fd, const void *p, size_t n) {
    ctl_kca_t f;
    MUST(fd == 4 && n > 0 && n <= CTL_KCA_MAX);
    if (g_eof) { errno = EPIPE; return -1; }
    if (g_full) { errno = EAGAIN; return -1; }
    if (n > 40000) n = 40000;
    memcpy(g_out + g_nout, p, n);
    g_nout += n;
    size_t used = 0;
    for (int k; (k = ctl_kca_next(g_out + used, g_nout - used, CTL_KCA_DAEMON, !g_hello, &f)) != 0; used += (size_t)k) {
        MUST(k > 0);
        g_hello = true;
        took(&f);
    }
    memmove(g_out, g_out + used, g_nout - used);
    g_nout -= used;
    return (ssize_t)n;
}

#define read f_read
#define write f_write
#define ctl_rpc_send f_send
#define ctl_rpc_recv f_recv
#define ctl_rpc_recv_done f_recv_done
#define ctl_bulk_get_on f_get_on
#define ctl_bulk_pump f_pump
#define ctl_bulk_keep f_keep
#define ctl_bulk_free f_free
#define ctl_bulk_kept_free f_kept_free
#define ctl_stream_find f_find
#include "../../src/ctrld/ctrl_sub.c"
#undef read
#undef write
#undef ctl_rpc_send
#undef ctl_rpc_recv
#undef ctl_rpc_recv_done

static ctrl_subs_t *R;

/* --- the steps -------------------------------------------------------------------------------------------------------------------------------------------------------------- */

static void say(const uint8_t *b, size_t n) {
    MUST(n && g_nin + n <= sizeof(g_in));
    memcpy(g_in + g_nin, b, n);
    g_nin += n;
}
static const char *const ZONE[] = { "\1a\4test", "\1b\4test", "\3www\1a\4test", "\1\001", "\4zone\4test\3sub", "\1a", "\1a\4tesu", "\1c" };

/* the list of the server: feeds a, b, ... that stay, go, are new, with upstreams of four */
static void list(void) {
    uint8_t b[CTL_KCA_SUB_MAX];
    const uint8_t x = next();
    uint32_t n = 0;
    if (g_nsub < SUBS && x & 1) {
        g_sub[g_nsub].number = g_nsub + 1;
        g_sub[g_nsub++].on = true;
    }
    if (x & 2 && g_nsub) {                       /* one goes */
        const unsigned s = next() % g_nsub;
        g_sub[s].on = false;
        for (int i = 0; i < NEEDS; i++) if (g_need[i].sub == (int)s) g_need[i].open = false;
    }
    for (unsigned s = 0; s < g_nsub; s++) {
        ctl_kca_up_t up[4];
        if (!g_sub[s].on) continue;
        if (n == CTL_KCA_SUBS) {
            g_sub[s].on = false;
            for (int i = 0; i < NEEDS; i++) if (g_need[i].sub == (int)s) g_need[i].open = false;
            continue;
        }
        const uint8_t u = x & 4 ? next() : 0x1b;
        const unsigned nup = 1 + (x >> 3 & 3);
        for (unsigned i = 0; i < nup; i++) {
            up[i] = (ctl_kca_up_t){ .addr = { .family = 4, .port = 954, .addr = { 192, 0, 2, u >> (2 * i) & 3 } } };
            snprintf(up[i].name, sizeof(up[i].name), "ns%u", u >> (2 * i) & 3);
        }
        char feed[] = "f0";
        feed[1] = (char)('a' + s % 26);
        say(b, ctl_kca_put_sub(b, g_sub[s].number, feed, up, nup));
        n++;
    }
    say(b, ctl_kca_put_subs(b, n));
}
static int sub_any(uint8_t x) {
    for (unsigned k = 0; k < g_nsub; k++) if (g_sub[(x + k) % g_nsub].on) return (int)((x + k) % g_nsub);
    return -1;
}
static const uint8_t *id_any(uint16_t type) {
    static uint8_t id[48];
    const uint8_t x = next();
    for (unsigned k = 0; k < OBJS && x < 250; k++) if (g_obj[(x + k) % OBJS].p && g_obj[(x + k) % OBJS].type == type) return g_obj[(x + k) % OBJS].id;
    memset(id, x, sizeof(id));
    return id;
}
static void need(int s) {
    uint8_t b[CTL_KCA_HDR + 400];
    const uint8_t x = next();
    int i = 0;
    unsigned open = 0;
    for (int k = 0; k < NEEDS; k++) open += g_need[k].open && g_need[k].sub == s;
    if (open >= CTL_KCA_NEEDS) return;
    while (g_need[i].open) if (++i == NEEDS) return;
    g_need[i].number = ++g_nneed;
    g_need[i].sub = s;
    g_need[i].open = true;
    g_need[i].begun = false;
    g_need[i].object = x & 1 ? CTL_KCA_ZONE : CTL_KCA_BUCKET;
    const char *const z = ZONE[x >> 1 & 7];
    say(b, ctl_kca_put_need(b, g_nneed, g_sub[s].number, g_need[i].object, id_any(REPL_OBJ_BUCKET), NULL, x & 1 ? (const uint8_t *)z : NULL, x & 1 ? strlen(z) + 1 : 0));
}
static void done(int s, uint8_t x) {
    uint8_t b[64];
    if (!g_sub[s].token || g_sub[s].done) {      /* one that has crossed the end */
        const uint64_t token = g_token ? 1 + x % g_token : 0;
        for (unsigned k = 0; k < g_nsub; k++) if (g_sub[k].token == token) return;
        if (x & 0x40) say(b, ctl_kca_put_done(b, token, x & 3));
        return;
    }
    say(b, ctl_kca_put_done(b, g_sub[s].token, x & 3));
    g_sub[s].done = true;
    if (!g_sub[s].ended) return;
    if (g_sub[s].need >= 0) g_need[g_sub[s].need].open = false;
    g_sub[s].token = 0;
}
/* The end is here, and the server says what it thinks of it */
static void done_all(void) {
    for (unsigned s = 0; s < g_nsub; s++) if (g_sub[s].token && g_sub[s].on) done((int)s, next());
}

/* an answer to one of the requests */
static void answer_one(void) {
    static uint8_t t[CTL_RPC_RESP_MAX], c[300000], l[CTL_RPC_REQ_MAX];
    const uint8_t x = next(), y = next();
    struct ask_ *a = NULL;
    size_t n = 0;
    for (unsigned i = 0; i < ASKS && !a; i++) if (g_ask[(x + i) % ASKS].c && !g_ask[(x + i) % ASKS].answered) a = &g_ask[(x + i) % ASKS];
    if (!a) return;
    a->answered = true;
    a->status = y & 0x80 ? next() % (CTL_ST_MAX + 1) : CTL_ST_OK;
    a->failed = y == 0x7f;
    a->more = y == 0x7e;
    if (a->op == CTL_OP_REPL_HEAD) {
        const uint8_t *id = NULL;
        ctl_tlv_t m;
        if (y & 1) {
            const size_t k = next() * (y & 2 ? 190u : 1u);
            const uint8_t v = next();
            for (size_t i = 0; i < k; i++) c[i] = (uint8_t)(v + i / 7);
            id = obj_make(REPL_OBJ_ROOT, c, k);
        } else if (y & 2) {
            id = id_any(REPL_OBJ_ROOT);
        } else if (ctl_tlv_find(a->tlv, a->len, CTL_T_MANIFEST, &m)) {
            id = m.val;
        }
        if (id) MUST(ctl_tlv_put(t, sizeof(t), &n, CTL_T_MANIFEST, id, 48) == CTL_OK);
        if (y & 0x10) MUST(ctl_tlv_put_u32(t, sizeof(t), &n, CTL_T_AGE, y & 0x40 ? 0xffffff00u + next() : next()) == CTL_OK);
        if (y & 0x20) MUST(ctl_tlv_put_u32(t, sizeof(t), &n, CTL_T_WAIT, (uint32_t)next() << (y & 0x40 ? 24 : 4)) == CTL_OK);
        if (y & 0x08) {
            uint8_t no[8] = { [7] = (uint8_t)(1 + (y >> 6)) };
            MUST(ctl_tlv_put(t, sizeof(t), &n, CTL_T_TIMES, no, 8) == CTL_OK);
        }
    } else if (a->op == CTL_OP_REPL_EXPIRE) {    /* a page of the list, or nearly: letters behind the one of the question, or one of the zones */
        ctl_tlv_t m, from;
        MUST(ctl_tlv_find(a->tlv, a->len, CTL_T_TIMES, &m));
        uint8_t no[8], last[256], at = 0;
        size_t k = 0, nl = 0;
        memcpy(no, m.val, 8);
        no[7] ^= y == 5;
        if (ctl_tlv_find(a->tlv, a->len, CTL_T_CURSOR, &from) && from.len > 1) at = from.val[1];
        for (unsigned i = y >> 4 & 3; i; i--) {
            const uint8_t one[3] = { 1, (uint8_t)(at + 1 + next() % 8), 0 };
            const uint8_t *const name = y & 2 ? (const uint8_t *)ZONE[next() & 7] : one;
            nl = name_len(name, 256);
            memcpy(l + k, name, nl);
            memcpy(last, name, nl);
            ctl_put32(l + k + nl, next() * 1000u);
            k += nl + 4;
            at = one[1];
        }
        if (k && y & 4) l[next() % k] ^= (uint8_t)(1 + next());
        MUST(ctl_tlv_put(t, sizeof(t), &n, CTL_T_TIMES, no, 8) == CTL_OK && ctl_tlv_put(t, sizeof(t), &n, CTL_T_ENTRIES, l, k) == CTL_OK);
        if (y & 8 && nl) MUST(ctl_tlv_put(t, sizeof(t), &n, CTL_T_CURSOR, last, nl - (y >> 6 & 1)) == CTL_OK);
    } else if (a->op == CTL_OP_REPL_CHANGES) {   /* to a manifest that REPL_HEAD can have named, or to the one of the question */
        ctl_tlv_t m;
        MUST(ctl_tlv_find(a->tlv, a->len, CTL_T_MANIFEST, &m));
        const uint8_t *const id = y & 1 ? m.val : id_any(REPL_OBJ_ROOT);
        const size_t k = y & 2 ? next() * 200u : next();
        memset(l, y, k);
        if (id) MUST(ctl_tlv_put(t, sizeof(t), &n, CTL_T_MANIFEST, id, 48) == CTL_OK);
        if (!(y & 4)) MUST(ctl_tlv_put(t, sizeof(t), &n, CTL_T_ZONES, l, k) == CTL_OK);
        if (y & 8) MUST(ctl_tlv_put_u32(t, sizeof(t), &n, CTL_T_LEFT, next()) == CTL_OK);                 /* it is not the end, or 0: nearly */
        if (y & 0x10) MUST(ctl_tlv_put_u32(t, sizeof(t), &n, CTL_T_AGE, y & 0x40 ? 0xffffff00u + next() : next()) == CTL_OK);
        if (y & 0x20) {
            uint8_t no[8] = { [7] = next() };
            MUST(ctl_tlv_put(t, sizeof(t), &n, CTL_T_TIMES, no, 8) == CTL_OK);
        }
    } else if (a->op == CTL_OP_REPL_BUCKETS) {   /* those that there are, or nearly */
        ctl_tlv_t z;
        size_t k = 0;
        MUST(ctl_tlv_find(a->tlv, a->len, CTL_T_BUCKETS, &z));
        for (size_t at = 0; at < z.len && !(y & 0x20 && at / 48 == (y & 3u)); at += 48) {
            const int o = obj_find(REPL_OBJ_BUCKET, z.val + (y & 0x10 ? z.len - 48 - at : at));
            const size_t len = o >= 0 && k + 4 + g_obj[o].nraw < 60000 ? g_obj[o].nraw : 0;
            ctl_put32(l + k, (uint32_t)len);
            if (len) memcpy(l + k + 4, g_obj[o].raw, len);
            k += 4 + len;
        }
        if (k > 0 && y & 4) l[(next() * 256u + next()) % k] ^= (uint8_t)(1 + next());
        if (k > 0 && y & 8) k -= next() % k;
        if (y & 0x40) memset(l + k, y, 200), k += 200;
        if (y != 0x81) MUST(ctl_tlv_put(t, sizeof(t), &n, CTL_T_BUCKETS, l, k) == CTL_OK);
    } else if (!(y & 1)) {                       /* a batch with zones of the plan, or nearly */
        ctl_tlv_t z;
        size_t k = 0, m = 0;
        MUST(ctl_tlv_find(a->tlv, a->len, CTL_T_ZONES, &z));
        for (size_t at = 0, e; at < z.len; at += e + 96) {
            const uint8_t v = next();
            const uint8_t *name = z.val + at;
            e = name_len(name, z.len - at);
            size_t nl = e;
            if (v == 1) continue;
            if (v == 2) name = (const uint8_t *)ZONE[next() & 7], nl = strlen(ZONE[0]) + 1, nl = name_len(name, 20);
            uint8_t id[48], tail[60] = { 0 };
            memset(id, v, sizeof(id));
            if (v != 3) {
                memcpy(l + m, name, nl);
                memcpy(l + m + nl, id, 48);
                ctl_put32(l + m + nl + 48, v == 6 ? CTL_AGE_NONE : v);
                m += nl + 52;
            }
            memcpy(c + k, name, nl);
            memset(c + k + nl, 0, 4);
            k += nl + 4;
            size_t size = 0;
            for (unsigned p = v >> 4 & 3; p; p--) {
                const size_t len = next() * (v & 8 ? 40u : 1u);
                if (!len) break;
                ctl_put32(c + k, (uint32_t)len);
                memset(c + k + 4, v, len);
                k += 4 + len;
                size += len;
            }
            memset(c + k, 0, 4);
            ctl_put64(tail + 4, size + (v == 4));
            memcpy(tail + 12, id, 48);
            tail[0] = v == 5;
            memcpy(c + k + 4, tail, 60);
            k += 64;
            if (k > sizeof(c) - 40000) break;
        }
        if (k > 0 && y & 4) c[(next() * 256u + next()) % k] ^= (uint8_t)(1 + next());
        if (m > 0 && y & 8) l[(next() * 256u + next()) % m] ^= (uint8_t)(1 + next());
        const uint8_t *const id = obj_make(REPL_OBJ_BATCH, c, k);
        if (!(y & 0x10) || y & 0x20) MUST(ctl_tlv_put(t, sizeof(t), &n, CTL_T_BATCH, id, 48) == CTL_OK);
        if (!(y & 0x10) || y & 0x40) MUST(ctl_tlv_put(t, sizeof(t), &n, CTL_T_ZONES, l, m) == CTL_OK);
    }
    if (ctl_tlv_check(t, n) != CTL_OK) n = 0;
    MUST((a->body = malloc(n + 1)) != NULL);     /* (its end is seen by ASan) */
    memcpy(a->body, t, n);
    a->blen = n;
}
/* a transfer ends */
static void xfer_end(void) {
    static const uint16_t ST[] = { CTL_ST_BUSY, CTL_ST_FAILED, CTL_ST_TIMEOUT, CTL_ST_NOT_FOUND };
    const uint8_t x = next();
    for (unsigned i = 0; i < XFERS; i++) {
        ctl_bulk_t *const b = g_x[(x + i) % XFERS].b;
        if (!b || b->result) continue;
        b->result = x & 1 ? CTL_BULK_ABORTED : CTL_BULK_PARTIAL;
        b->status = ST[x >> 1 & 3];
        return;
    }
}
static void session(uint8_t x) {
    ctrl_up_t *const u = g_up[x % 8];
    if (!u) return;
    if (u->up) {
        if (x & 0x40) u->up = false;             /* (it is closed, and the turn after that says so) */
        R->e.ended(R->e.arg, u);
        for (unsigned i = 0; i < ASKS; i++) MUST(g_ask[i].c != u->conn || x & 0x40);
        for (unsigned i = 0; i < ASKS; i++) if (g_ask[i].c == u->conn) ask_end(&g_ask[i]);
        for (unsigned i = 0; i < XFERS; i++) MUST(!g_x[i].b || g_x[i].c != u->conn);
        free(u->conn);
        MUST((u->conn = malloc(1)) != NULL);
        u->up = !(x & 0x80);
    } else {
        u->up = true;
    }
}
void ctrl_up_free(ctrl_up_t *u, uint64_t mono) {
    unsigned i = 0;
    (void)mono;
    while (g_up[i] != u) i++;
    g_up[i] = NULL;
    for (unsigned k = 0; k < ASKS; k++) {
        MUST(g_ask[k].c != u->conn || !u->up);
        if (g_ask[k].c == u->conn) ask_end(&g_ask[k]);
    }
    for (unsigned k = 0; k < XFERS; k++) MUST(!g_x[k].b || g_x[k].c != u->conn);
    free(u->conn);
    free(u);
}

static void no_watch(void *arg, int fd) { (void)arg; (void)fd; }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static uint8_t b[1000];
    ctl_now_t now = { CTL_SEC, CTL_SEC };
    const char *why;
    if (size > 6000) return 0;
    if (!C) MUST(ctl_crypto_new(&C) != CTL_ERR);
    D = data;
    N = size;
    g_nin = g_nout = 0;
    g_eof = g_full = g_hello = g_raw = g_down = g_no_stream = false;
    g_nsub = g_nneed = g_nobj = g_flow = 0;
    g_token = 0;
    memset(g_need, 0, sizeof(g_need));
    MUST((R = ctrl_subs_open(C, -1, 3, 4, -1, no_watch, NULL)) != NULL);
    say(b, ctl_kca_put_hello(b));
    list();
    for (unsigned s = 0; s < g_nsub; s++) if (g_sub[s].on) say(b, ctl_kca_put_state(b, g_sub[s].number, NULL, CTL_AGE_NONE));
    while (N && g_nin < sizeof(g_in) - 10000) {
        const uint8_t x = next();
        const int s = g_nsub ? sub_any(next()) : -1;
        switch (x & 15) {
            case 0: if (x == 0) { g_raw = true; for (size_t c = next() % 100; c && N; c--) g_in[g_nin++] = next(); } break;
            case 1: list(); break;
            case 2: if (s >= 0) say(b, ctl_kca_put_state(b, g_sub[s].number, x & 0x10 ? NULL : id_any(REPL_OBJ_ROOT), x & 0x20 ? CTL_AGE_NONE : x)); break;
            case 3: case 4: for (int k = 0; s >= 0 && k <= x >> 6; k++) need(s); break;
            case 5: if (s >= 0) done(s, next()); break;
            case 6: done_all(); break;
            case 7: case 8: case 9: answer_one(); break;
            case 10: xfer_end(); break;
            case 11: session(next()); break;
            case 12: (void)obj_make(REPL_OBJ_BUCKET, data, next() % (size + 1)); break;
            case 13:
                g_full = x & 0x10;
                g_no_stream = x & 0x20;
                g_down = x & 0x40;
                if (x == 0xff) g_eof = true;
                break;
            default: now.mono += (uint64_t)(x >> 4) * (x & 1 ? 5 * CTL_SEC : 50 * CTL_MSEC); break;
        }
        g_flow = x >> 4;
        ctrl_subs_read(R);
        for (int k = 0; ctrl_subs_turn(R, now) <= now.mono; k++) MUST(k < 2000);
        if (ctrl_subs_over(R, &why)) {
            if (!g_raw && why) fprintf(stderr, "%s\n", why);
            MUST(g_raw || !why);
            break;
        }
    }
    ctrl_subs_free(R);
    for (unsigned i = 0; i < ASKS; i++) if (g_ask[i].c) ask_end(&g_ask[i]);
    for (unsigned i = 0; i < 64; i++) MUST(!g_up[i]);
    for (unsigned i = 0; i < OBJS; i++) free(g_obj[i].p), g_obj[i].p = NULL, free(g_obj[i].raw), g_obj[i].raw = NULL;
    for (unsigned i = 0; i < SUBS; i++) free(g_sub[i].mem);
    memset(g_sub, 0, sizeof(g_sub));
    return 0;
}
