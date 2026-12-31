/*
 * fuzz_ctrl_kca_backend.c - libFuzzer harness for the Backend's end of the pipes that the zones of other servers' feeds come over (src/server/xfr/dns_repl_sub.c, src/ctl/ctl_kca.c) against a
 * karidns-ctrl that has been taken over, or that passes on what a hostile upstream gives (docs/kdctl1-spec.md 14.11).
 *
 * The input is a list of steps, one for each time that the thread waits: octets of any kind, objects that are right, nearly right or not asked for, answers in any order, a pipe that takes little,
 * time that goes by, reloads.  Whatever comes: what goes out is a stream of whole frames, every number of a need is new, an object has one DONE at most, and is known; a zone that is served has the
 * content of one of the upstreams, whole; and none goes that the manifest in force lists.
 */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "ctl_kca.h"

#define MUST(c) do { if (!(c)) { fprintf(stderr, "line %d: %s\n", __LINE__, #c); abort(); } } while (0)

static ssize_t f_read(int fd, void *p, size_t n);
static ssize_t f_write(int fd, const void *p, size_t n);
static int f_poll(struct pollfd *p, nfds_t n, int ms);
static int64_t g_ms;
static int64_t f_mono(void) { return ++g_ms; }      /* (the same input does the same thing) */
static int f_close(int fd) { MUST(fd == 3 || fd == 4); return 0; }
static int f_usleep(useconds_t us) { g_ms += us / 1000; return 0; }
static int f_cond_timedwait(pthread_cond_t *c, pthread_mutex_t *m, const struct timespec *ts) { (void)c; (void)m; (void)ts; g_ms += 1000; return 0; }
#include "dns_db_store.h"
#include "dns_long_work.h"
#include "dns_repl_manifest.h"
#include "dns_server_internal.h"
#include "dns_snapshot_rcu.h"
#include "dns_utils.h"
#include "dns_wire.h"
#include "dns_xfr_store.h"
#include "dns_zone_krs.h"
#include "dns_zone_krs_build.h"
#include "dns_zone_parser.h"
#include "dns_zone_settings.h"
#define read f_read
#define write f_write
#define poll f_poll
#define close f_close
#define usleep f_usleep
#define pthread_cond_timedwait f_cond_timedwait
#define dns_mono_ms f_mono
#include "../../src/server/xfr/dns_repl_sub.c"
#undef read
#undef write
#undef poll
#undef close
#undef usleep
#undef pthread_cond_timedwait
#undef dns_mono_ms
#undef CHECK
#include "../ctl_test.h"
#include "../repl_world.h"

/* what the server core and the zone store have.  No store: test_repl_sub.c has it */
_Atomic int g_control_kq = -1;
int g_notify_ipc[2] = {-1, -1};
int g_broker_sock = -1;
config_rcu_t g_config_db;
_Atomic int g_xfers_running = 0;
_Atomic int g_worker_count;
_Atomic(worker_ctx_t *) g_worker_ctxs;
int g_cwd_fd = -1;
char g_startup_cwd[PATH_MAX] = "";
_Atomic bool g_privilege_drop_complete, g_test_threads_stop;
server_config_t *acquire_config_snapshot(void) { return atomic_load_explicit(&g_config_db.active, memory_order_acquire); }
void release_config_snapshot(server_config_t *snap) { (void)snap; }
int broker_connect(int family, int type, struct sockaddr *addr, size_t addr_len) { (void)family; (void)type; (void)addr; (void)addr_len; return -1; }
int broker_connect_opts(int family, int type, struct sockaddr *addr, size_t addr_len, const tcp_sockopts_t *o) { (void)o; return broker_connect(family, type, addr, addr_len); }
ssize_t send_tcp_dns_message(int fd, const uint8_t *msg, size_t len) { (void)fd; (void)msg; return (ssize_t)len; }
int read_dns_tcp_message(int fd, tcp_stream_ctx_t *ctx, uint8_t **msg_out, uint16_t *msg_len_out) { (void)fd; (void)ctx; (void)msg_out; (void)msg_len_out; return -1; }
void submit_response_log(log_action_t action, const char *client_ip, int client_port, const char *qname, uint16_t qclass, uint16_t qtype, uint8_t rcode, bool has_edns, bool dnssec_ok) {
    (void)action; (void)client_ip; (void)client_port; (void)qname; (void)qclass; (void)qtype; (void)rcode; (void)has_edns; (void)dnssec_ok;
}
void queries_watch(struct long_work *w) { w->give_way = NULL; }
void dec_tcp_clients(void) {}
void inc_tcp_clients(void) {}
size_t resolve_ip_port_to_sockaddr(const char *ip, int port, struct sockaddr_storage *out) { (void)ip; (void)port; (void)out; return 0; }
bool xfr_store_active(void) { return false; }
bool xfr_store_replicas_on(void) { return false; }
bool xfr_store_replicas_tried(void) { return true; }
xfr_repl_sub_t *xfr_store_replica_subs(size_t *n) { *n = 0; return NULL; }
bool xfr_store_replica_look(zone_db_entry_t *e, xfr_repl_copy_t *o) { (void)e; (void)o; return false; }
int xfr_store_replica_put(zone_db_entry_t *e, bool still) { (void)e; (void)still; return -ENOENT; }
int xfr_store_replica_mark(zone_db_entry_t *e, uint32_t serial, time_t last_ok, bool still) { (void)e; (void)serial; (void)last_ok; (void)still; return -ENOENT; }
int xfr_store_replica_sub(const char *view, const char *feed, time_t last_ok, const xfr_repl_list_t *list) { (void)view; (void)feed; (void)last_ok; (void)list; return -ENOENT; }
int xfr_store_replica_delete(const char *view, const char *zone, bool (*goes)(void *, const char *, bool), void *ud) { (void)view; (void)zone; (void)goes; (void)ud; return 1; }
int xfr_store_replica_commit(void) { return 0; }
uint64_t xfr_store_replicas_gen(void) { return 0; }
void xfr_store_replicas_sweep(void) {}
bool xfr_store_replica_room(void) { return false; }
bool xfr_store_replica_restore(zone_db_entry_t *e) { (void)e; return false; }

void syslog(int priority, const char *format, ...) { (void)priority; (void)format; }

/* --- the pipes ---------------------------------------------------------------------------------------------------------------------------------------------------------- */
static const uint8_t *D;
static size_t N;
static uint8_t next(void) { return N ? (N--, *D++) : 0; }

static up_t E;                                   /* an upstream whose feed is empty */
static up_t *const UPS[4] = { &U[0], &U[1], &E, &U[0] };
static struct { uint8_t b[2000]; size_t n; } CH[3][3], OLDER[3];      /* the object CHANGES that leads from one to the other; TIMES with the zones of one */
static uint8_t g_in[CTL_KCA_MAX * 4];
static size_t g_nin, g_room;
static bool g_eof, g_greeted;
static uint8_t g_out[CTL_KCA_MAX * 2];           /* the last frame that goes out */
static size_t g_nout;
/* what the Backend has said, and what was sent to it */
#define WANTS 64
static struct { uint32_t need, sub; uint8_t object, id[48], has[48], zone[256]; uint16_t zone_len; } W[WANTS];
static unsigned g_nw;
static uint32_t g_sub[4], g_need;
static unsigned g_nsub;
static uint64_t g_token;
static uint8_t g_done[4096];                     /* of a token: 1 it was sent, 2 it has its DONE */
static bool g_wild;                              /* there were octets of any kind, which can be a BEGIN that this does not know */

static void went_out(const ctl_kca_t *f) {
    switch (f->type) {
        case CTL_KCA_SUB: g_sub[g_nsub++ % 4] = f->sub; break;
        case CTL_KCA_NEED:
            MUST(f->need > g_need && (f->object == CTL_KCA_BUCKET || f->object == CTL_KCA_ZONE));
            g_need = f->need;
            if (g_nw == WANTS) memmove(W, W + 1, sizeof(W) - sizeof(W[0])), g_nw--;
            W[g_nw].need = f->need;
            W[g_nw].sub = f->sub;
            W[g_nw].object = f->object;
            memcpy(W[g_nw].id, f->id, 48);
            memcpy(W[g_nw].has, f->has, 48);
            W[g_nw].zone_len = f->zone_len;
            if (f->zone) memcpy(W[g_nw].zone, f->zone, f->zone_len);
            g_nw++;
            break;
        case CTL_KCA_DONE:
            MUST(g_wild || (f->token >= 1 && f->token <= g_token && g_done[f->token % sizeof(g_done)] == 1));
            g_done[f->token % sizeof(g_done)] = 2;
            break;
        default: break;
    }
}
static ssize_t f_write(int fd, const void *p, size_t n) {
    MUST(fd == 4 && n > 0);
    if (g_eof) { errno = EPIPE; return -1; }
    if (n > g_room) n = g_room;
    if (n > sizeof(g_out) - g_nout) n = sizeof(g_out) - g_nout;
    if (n == 0) { errno = EAGAIN; return -1; }
    memcpy(g_out + g_nout, p, n);
    g_nout += n;
    g_room -= n;
    ctl_kca_t f;
    size_t at = 0;
    int k;
    while ((k = ctl_kca_next(g_out + at, g_nout - at, CTL_KCA_BACKEND, !g_greeted, &f)) > 0) {
        g_greeted = true;
        went_out(&f);
        at += (size_t)k;
    }
    MUST(k == 0);
    memmove(g_out, g_out + at, g_nout - at);
    g_nout -= at;
    return (ssize_t)n;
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

static uint8_t *in(void) { return g_in + g_nin; }
/* a whole object, or a part of one: s says what is wrong with it */
static void object(uint32_t sub, uint32_t need, uint8_t kind, const uint8_t id[48], const uint8_t *zone, size_t zone_len, const uint8_t *p, size_t n, uint8_t s, bool diff) {
    uint8_t other[48];
    memcpy(other, id, 48);
    if ((s & 0xE0) == 0x20) other[next() % 48] ^= 1;
    if (n > 30000 || g_token + 2 > sizeof(g_done)) return;
    g_done[++g_token] = 1;
    g_nin += ctl_kca_put_begin(in(), g_token, sub, need, kind, kind == CTL_KCA_ZONE ? &(ctl_kca_zone_t){ diff != ((s & 0xF0) == 0xB0), s & 1, s & 2 ? s * 100000u : 0 } : NULL, other, zone, zone_len);
    const size_t cut = (s & 0xE0) == 0x40 ? next() * n / 256 : n;
    if (cut) {
        const size_t h = ctl_kca_put_data(in(), g_token, cut);
        memcpy(in() + h - cut, p, cut);
        if ((s & 0xE0) == 0x60) in()[h - cut + (next() * 257u + next()) % cut] ^= (uint8_t)(1u << next() % 8);
        g_nin += h;
    }
    if ((s & 0xE0) != 0x80) g_nin += ctl_kca_put_end(in(), g_token, (s & 0xE0) == 0x40);
}
static void answer(uint8_t s) {                  /* to one of the needs */
    if (!g_nw) return;
    const unsigned i = next() % g_nw;
    const uint8_t *p = NULL, *id = NULL;
    size_t n = 0;
    for (int u = 0; u < 3; u++) {
        up_t *const up = UPS[(u + (s >> 3)) % 3];
        if (W[i].object == CTL_KCA_BUCKET) {
            for (unsigned k = 0; k < KRM_BUCKETS && !p; k++) if (krm_root_has(&up->r, k) && memcmp(up->r.id[k], W[i].id, 48) == 0) p = up->bucket[k].p, n = up->bucket[k].n, id = up->r.id[k];
        } else {
            uint8_t b[256];
            for (int k = 0; k < up->n && !p; k++)
                if (up->z[k].there && wire(up->z[k].name, b) == W[i].zone_len && memcmp(b, W[i].zone, W[i].zone_len) == 0) p = up->z[k].s.p, n = up->z[k].s.n, id = up->z[k].id;
        }
    }
    /* a difference, when the version is known that it starts from: the right one, one that says something else of itself, one with another octet, one that starts elsewhere */
    static buf_t d;
    const uint8_t k = p && W[i].object == CTL_KCA_ZONE && stream_of(W[i].has) ? next() : 0;
    const bool diff = (k & 1) && krd_between(k & 8 ? id : W[i].has, id, k & 2 ? id : W[i].has, k & 4 ? W[i].has : id, &d);
    if (diff && k & 16) d.p[(next() * 257u + next()) % d.n] ^= (uint8_t)(1u << next() % 8);
    if (diff) p = d.p, n = d.n;
    if (p && s % 8 != 7) object(W[i].sub, W[i].need, W[i].object, id, W[i].object == CTL_KCA_ZONE ? W[i].zone : NULL, W[i].zone_len, p, n, s, diff);
    else g_nin += ctl_kca_put_not_there(in(), W[i].need, W[i].sub);
    if (!(s & 0x10)) W[i] = W[--g_nw];           /* (else it is answered once more, some time) */
}

static void conf(unsigned which);
/* The thread waits: karidns-ctrl does the next thing */
static int f_poll(struct pollfd *p, nfds_t np, int ms) {
    const uint8_t s = next();
    const size_t was = g_nin;
    MUST(p[0].fd == 3 && (np == 1 || p[1].fd == 4) && ms >= 0);
    const uint32_t sub = g_nsub ? g_sub[(s >> 6) % (g_nsub < 4 ? g_nsub : 4)] : 1;
    if (N == 0) g_eof = true;
    else if (g_nin < sizeof(g_in) - 2 * CTL_KCA_MAX) switch (s % 16) {
        case 0:
            g_wild = true;
            for (size_t k = next(); k && N; k--) g_in[g_nin++] = next();
            break;
        case 1: g_nin += ctl_kca_put_hello(in()); break;
        case 2: case 3: {
            const unsigned which = next() % 4;
            const up_t *const u = UPS[which];
            const uint8_t k = s & 0x30 ? 0 : next();
            if (k % 8 == 2 && k & 0x10) {        /* a list of zones that are older */
                object(sub, 0, CTL_KCA_TIMES, u->id, NULL, 0, OLDER[which % 3].b, OLDER[which % 3].n, k, false);
                break;
            }
            if (k % 8 == 1 && k & 0x10) {
                const unsigned a = next() % 3, b = next() % 3;
                object(sub, 0, CTL_KCA_CHANGES, UPS[b]->id, NULL, 0, CH[a][b].b, CH[a][b].n, k, false);
                break;
            }
            object(sub, 0, k % 8 == 1 ? CTL_KCA_CHANGES : k % 8 == 2 ? CTL_KCA_TIMES : CTL_KCA_ROOT, u->id, NULL, 0, u->root, u->root_len, k, false);
            break;
        }
        case 4: case 5: case 6: case 7: answer(0); break;
        case 8: answer(next()); break;
        case 9: g_nin += ctl_kca_put_fresh(in(), sub, UPS[next() % 4]->id, s & 0x10 ? next() * 100000u : 0); break;
        case 10: g_nin += ctl_kca_put_link(in(), sub, next() % 4, s >> 7, "a reason"); break;
        case 11: g_nin += ctl_kca_put_end(in(), g_token - next() % 3, next() % 2); break;
        case 12: g_ms += next() * 1000; break;
        case 13: conf(next()); break;
        case 14: g_room += next() * 16u; break;
        default: g_room += 1u << 20; break;
    }
    if (g_nin > was && (s & 0xF0) == 0xF0) g_wild = true, g_in[was + (next() * 257u + next()) % (g_nin - was)] ^= (uint8_t)(1u << next() % 8);
    g_ms += ms;
    p[0].revents = g_nin || g_eof ? POLLIN : 0;
    if (np == 2) p[1].revents = g_room ? POLLOUT : 0;
    return p[0].revents || (np == 2 && p[1].revents);
}

/* --- the server ---------------------------------------------------------------------------------------------------------------------------------------------------------- */
static server_config_t g_conf[5];
static uint64_t g_gen;
static void conf(unsigned which) {               /* a reload, as the control thread makes it */
    static server_config_t *was;
    server_config_t *const c = &g_conf[which % 5 == 4 ? 1 : which % 5];
    if (c == was) return;                        /* (each is there once, and the one before has to stay) */
    was = c;
    c->generation = ++g_gen;
    repl_sub_reload(true);
    (void)rcu_writer_publish(&g_config_db.active, c);
    MUST(rebuild_zone_db_from_config(c, true) >= 0);
    repl_sub_reload(false);
}
static void older_make(void) {
    for (int a = 0; a < 3; a++) {
        const uint8_t *last = NULL;
        size_t last_len = 0;
        for (;;) {                               /* the next name in the order of KRM1 */
            uint8_t w[256], best[256];
            size_t bl = 0;
            for (int i = 0; i < UPS[a]->n; i++) {
                const size_t l = wire(UPS[a]->z[i].name, w);
                const int c = last ? memcmp(last, w, last_len < l ? last_len : l) : -1, d = bl ? memcmp(w, best, l < bl ? l : bl) : -1;
                if (c < 0 || (c == 0 && last_len < l)) if (d < 0 || (d == 0 && l < bl)) memcpy(best, w, bl = l);
            }
            if (!bl) break;
            MUST(OLDER[a].n + bl + 4 <= sizeof(OLDER[a].b));
            last = memcpy(OLDER[a].b + OLDER[a].n, best, bl);
            last_len = bl;
            ctl_put32(OLDER[a].b + OLDER[a].n + bl, (uint32_t)(OLDER[a].n * 1000));
            OLDER[a].n += bl + 4;
        }
    }
}
static void changes_make(void) {
    for (int a = 0; a < 3; a++) {
        for (int b = 0; b < 3; b++) {
            uint8_t *const p = CH[a][b].b;
            size_t n = 48;
            memcpy(p, UPS[a]->id, 48);
            for (int i = 0; i < UPS[a]->n; i++) n += change_put(p + n, &UPS[a]->z[i], 2);      /* (all go, and those of the other one come: the last word counts) */
            for (int i = 0; i < UPS[b]->n; i++) n += change_put(p + n, &UPS[b]->z[i], UPS[b]->z[i].there ? 0 : 1);
            MUST(n <= sizeof(CH[a][b].b));
            CH[a][b].n = n;
        }
    }
}
static void server(void) {
    #define RC "options { remote-control { listen-on { 192.0.2.1; }; user \"p3\"; tx-user \"p4\"; }; };\n"
    #define UP "upstreams { \"ns1\" 192.0.2.7; \"ns2\" 192.0.2.8; };"
    static const char *const TEXT[4] = { RC "replicate \"one\" { " UP " };\n", RC "replicate \"one\" { " UP " };\nreplicate \"two\" { " UP " };\n",
        RC "replicate \"two\" { " UP " };\nzone \"a.test\" { type master; };\n", RC };
    for (int i = 0; i < 4; i++) {
        char t[1000];
        snprintf(t, sizeof(t), "%s", TEXT[i]);
        MUST(parse_named_conf(t, &g_conf[i]) == 0);
    }
    has(&U[0], "a.test.", 1, 2, NULL);
    has(&U[0], "b.test.", 1, 200, NULL);
    has(&U[0], "sub.a.test.", 1, 1, NULL);
    uz(&U[0], "lost.test.")->in = true;
    has(&U[1], "a.test.", 2, 3, "allow-transfer { any; };\n");
    has(&U[1], "b.test.", 1, 1, NULL);
    has(&U[1], ".", 9, 1, NULL);
    has(&U[1], "d.test.", 7, 0, NULL);
    manifest(&U[0]);
    manifest(&U[1]);
    manifest(&E);
    changes_make();
    older_make();
    atomic_store(&g_privilege_drop_complete, true);
    repl_sub_prepare();
    rcu_aux_thread_pin();
}

/* what is served is one of the contents above, whole; and what the manifest in force of a feed lists is served, unless a reload has just been */
static void look(void) {
    rcu_aux_read_lock();
    zone_db_snapshot_t *const snap = acquire_zone_snapshot();
    const server_config_t *const cfg = acquire_config_snapshot();
    static const char *const NAME[] = { "a.test.", "b.test.", "sub.a.test.", "lost.test.", ".", "d.test." };
    for (size_t i = 0; i < sizeof(NAME) / sizeof(NAME[0]); i++) {
        const zone_db_entry_t *const e = snapshot_get_zone_in_view(snap, "__default__", NAME[i]);
        const zone_version_t *const v = e && e->source == ZONE_SRC_REPLICA ? atomic_load(&e->rcu.active) : NULL;
        if (v && v->image && v->image->n_rrs) {
            const uint32_t serial = atomic_load(&e->serial);
            bool known = false;
            for (int u = 0; u < 2; u++) for (int k = 0; k < U[u].n; k++) known = known || (U[u].z[k].there && strcmp(U[u].z[k].name, NAME[i]) == 0 && U[u].z[k].serial == serial);
            MUST(known && rx_slot_get(&zone_xr(e)->rxcfg) != NULL);
        }
        for (unsigned k = 0; k < T.n && T.gen == cfg->generation && !T.look && !atomic_load(&g_replica_recheck); k++) {
            const sub_t *const s = &S[T.order[k]];
            uint8_t w[256];
            const size_t n = wire(NAME[i], w);
            const int b = krm_bucket_of(w, n);
            if (s->now && repl_manifest_at(s->now, (unsigned)b, w, n, NULL)) MUST(e != NULL);
        }
    }
    rcu_aux_read_unlock();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool up;
    int64_t tick = 0;
    ctl_kca_t f;
    if (size > 20000) return 0;
    if (!up) server();
    up = true;
    /* the parser alone, at a buffer that ends where the octets end */
    uint8_t *const p = malloc(size + 1);
    MUST(p);
    memcpy(p, data, size);
    const int k = ctl_kca_next(p, size, CTL_KCA_DAEMON, size & 1, &f);
    MUST(k <= (int)size && (k <= 0 || !f.zone || (f.zone >= p && f.zone + f.zone_len <= p + k)) && (k <= 0 || !f.data || (f.data >= p && f.data + f.len <= p + k)));
    if (k > 1) MUST(ctl_kca_next(p, (size_t)k - 1, CTL_KCA_DAEMON, size & 1, &f) == 0);
    free(p);
    D = data;
    N = size;
    g_nin = g_nout = g_room = 0;
    g_eof = g_greeted = g_wild = false;
    g_nw = g_nsub = 0;
    g_need = 0;
    g_token = 0;
    memset(g_done, 0, sizeof(g_done));
    memset(g_note, 0, sizeof(g_note));
    g_ms = 0;
    conf(0);
    M.in = 3;
    M.out = 4;
    T.tried = true;
    do {
        turn(&tick);
        look();
    } while (L.in >= 0);
    all_free();
    conf(3);
    zone_retire_process(true);
    gc_snapshot_wait_idle();
    return 0;
}
