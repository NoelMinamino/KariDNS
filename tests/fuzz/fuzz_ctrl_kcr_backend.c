/*
 * fuzz_ctrl_kcr_backend.c - libFuzzer harness for the Backend's end of the pipes that the zones of the feeds go over (src/server/xfr/dns_repl_pub.c, src/ctl/ctl_kcr.c) against a
 * karidns-ctrl that has been taken over (docs/kdctl1-spec.md 14.10).
 *
 * The input is a list of steps, one for each time that the thread waits: octets of any kind, requests that are right or nearly, a pipe that takes little.  Whatever karidns-ctrl does: what goes
 * out is a stream of whole frames, every WANT that was accepted has one END, a stream has the id that its END says, only zones of the feed go out, and every version of a zone is let go.
 */
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "ctl_kcr.h"

#define MUST(c) do { if (!(c)) { fprintf(stderr, "line %d: %s\n", __LINE__, #c); abort(); } } while (0)

static ssize_t f_read(int fd, void *p, size_t n);
static ssize_t f_write(int fd, const void *p, size_t n);
static int f_poll(struct pollfd *p, nfds_t n, int ms);
static int f_next(const uint8_t *b, size_t len, ctl_kcr_side_t from, bool first, ctl_kcr_t *f);
static int64_t g_ms;
static int64_t f_mono(void) { return ++g_ms; }      /* (the same input does the same thing) */
static int f_close(int fd) { MUST(fd == 3 || fd == 4); return 0; }
static int f_usleep(useconds_t us) { g_ms += us / 1000; return 0; }
#define REPL_STALL_MS 30000
#define REPL_NEWS_MS 1
#define REPL_LATE_MS 60000
#include "dns_server_internal.h"
#include "dns_snapshot_rcu.h"
#include "dns_utils.h"
#define read f_read
#define write f_write
#define poll f_poll
#define close f_close
#define usleep f_usleep
#define ctl_kcr_next f_next
#define dns_mono_ms f_mono
#include "../../src/server/xfr/dns_repl_pub.c"
#undef read
#undef write
#undef poll
#undef close
#undef usleep
#undef ctl_kcr_next
#undef dns_mono_ms

/* (this server takes no feed) */
bool repl_relay_get(const char *view, const char *feed, repl_relay_t *out) { (void)view; (void)feed; (void)out; return false; }
void repl_relay_drop(repl_relay_t *r) { (void)r; }

/* what the server core has */
_Atomic int g_control_kq = -1;
int g_notify_ipc[2] = {-1, -1};
int g_broker_sock = -1;
config_rcu_t g_config_db;
_Atomic int g_xfers_running = 0;
_Atomic int g_worker_count;
_Atomic(worker_ctx_t *) g_worker_ctxs;
int g_cwd_fd = -1;
char g_startup_cwd[PATH_MAX] = "";
_Atomic bool g_privilege_drop_complete;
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
void syslog(int priority, const char *format, ...) { (void)priority; (void)format; }

/* --- the pipes ---------------------------------------------------------------------------------------------------------------------------------------------------------- */
static const uint8_t *D;
static size_t N;
static uint8_t next(void) { return N ? (N--, *D++) : 0; }

static uint8_t g_in[70000];
static size_t g_nin, g_room;
static bool g_eof;
/* the last frame that goes out, and what it belongs to */
static uint8_t g_out[CTL_KCR_MAX];
static size_t g_nout;
static struct { bool greeted, begun; uint64_t token, size; krs_reader_t *r; unsigned ends; } O;
static unsigned g_wants;
static int f_next(const uint8_t *b, size_t len, ctl_kcr_side_t from, bool first, ctl_kcr_t *f) {
    const int k = ctl_kcr_next(b, len, from, first, f);
    g_wants += k > 0 && f->type == CTL_KCR_WANT;
    return k;
}

static const char *const ZONE[] = { "\1a\4test", "\3big\4test", "\3out\4test", "\4lost\4test", "" };     /* two that are there, one that is not in the feed 1, one without a file, the root */

static void went_out(const ctl_kcr_t *f) {
    krs_item_t it;
    krs_rc_t rc;
    uint8_t id[KRS_ID_LEN];
    O.greeted = true;
    switch (f->type) {
        case CTL_KCR_BEGIN:
            MUST(!O.begun && (O.r = krs_reader_new(false)) != NULL);
            O.begun = true;
            O.token = f->token;
            O.size = 0;
            break;
        case CTL_KCR_DATA:
            MUST(O.begun && f->token == O.token);
            O.size += f->len;
            krs_reader_feed(O.r, f->data, f->len);
            while ((rc = krs_reader_next(O.r, &it)) == KRS_OK) { }
            MUST(rc == KRS_MORE);
            break;
        case CTL_KCR_END:
            MUST((!O.begun || f->token == O.token) && ++O.ends <= g_wants && (O.begun || f->state != CTL_KCR_OK));
            MUST(f->state != CTL_KCR_OK || (krs_reader_finish(O.r, id) == KRS_OK && memcmp(id, f->id, sizeof(id)) == 0 && f->size == O.size));
            krs_reader_free(O.r);
            O.r = NULL;
            O.begun = false;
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
    ctl_kcr_t f;
    size_t at = 0;
    int k;
    while ((k = ctl_kcr_next(g_out + at, g_nout - at, CTL_KCR_BACKEND, !O.greeted, &f)) > 0) {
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

/* The thread waits: karidns-ctrl does the next thing */
static int f_poll(struct pollfd *p, nfds_t np, int ms) {
    static uint64_t token;
    uint8_t *const b = g_in + g_nin;
    const uint8_t s = next();
    size_t n = 0;
    MUST(p[0].fd == 3 && (np == 1 || p[1].fd == 4) && ms >= 0);
    if (N == 0 || g_nin > sizeof(g_in) - 1000) g_eof = true;
    else switch (s % 8) {
        case 0:
            for (size_t k = next(); k && N; k--) b[n++] = next();
            break;
        case 1: n = ctl_kcr_put_hello(b); break;
        case 2: case 3: case 4: {
            const char *const z = ZONE[next() % 5];
            uint8_t id[CTL_KCR_ID];
            memset(id, next(), sizeof(id));
            n = ctl_kcr_put_want(b, ++token, next() % 4, (const uint8_t *)z, strlen(z) + 1, id, s & 0x20 ? id : NULL);
            break;
        }
        case 5: n = ctl_kcr_put_cancel(b, token - (s & 0x20 ? 1 : 0)); break;
        case 6: g_room += (size_t)next() * (s & 0x20 ? 4096 : 16); break;
        default: g_room += 1u << 20; break;
    }
    if (n && s & 0x40) b[next() % n] ^= (uint8_t)(1u << next() % 8);
    g_nin += n;
    p[0].revents = g_nin || g_eof ? POLLIN : 0;
    if (np == 2) p[1].revents = g_room ? POLLOUT : 0;
    return p[0].revents || (np == 2 && p[1].revents);
}

/* --- the server ---------------------------------------------------------------------------------------------------------------------------------------------------------- */
static void zone_file(const char *dir, const char *file, const char *zone, unsigned records) {
    char p[300];
    snprintf(p, sizeof(p), "%s/%s", dir, file);
    FILE *const f = fopen(p, "w");
    MUST(f);
    fprintf(f, "$ORIGIN %s\n$TTL 300\n@ SOA ns1 h 1 3600 600 86400 60\n@ NS ns1\nns1 A 192.0.2.1\n", zone);
    for (unsigned i = 0; i < records; i++) fprintf(f, "n%u TXT \"%0200u\"\n", i, i);
    fclose(f);
}
static void server(void) {
    static server_config_t c;
    char dir[200], text[2000];
    const char *const tmp = getenv("TMPDIR");
    snprintf(dir, sizeof(dir), "%s/fuzz_kcr.XXXXXX", tmp && *tmp ? tmp : "/tmp");
    MUST(mkdtemp(dir));
    zone_file(dir, "a", "a.test.", 2);
    zone_file(dir, "big", "big.test.", 400);
    zone_file(dir, "out", "out.test.", 1);
    snprintf(text, sizeof(text), "options { remote-control { listen-on { 192.0.2.1; }; user \"p3\"; tx-user \"p4\"; }; };\n"
             "zone \"a.test\" { type master; file \"%s/a\"; }; zone \"big.test\" { type master; file \"%s/big\"; }; zone \"out.test\" { type master; file \"%s/out\"; };\n"
             "zone \"lost.test\" { type master; file \"%s/lost\"; };\n"
             "publish-feed \"all\" { peers { r1; }; }; publish-feed \"some\" { peers { r2; }; zones { \"a.test\"; \"big.test\"; \"lost.test\"; }; };\n", dir, dir, dir, dir);
    MUST(parse_named_conf(text, &c) == 0);
    c.generation = 1;
    (void)rcu_writer_publish(&g_config_db.active, &c);
    (void)rebuild_zone_db_from_config(&c, false);
    static const char *const F[] = { "a", "big", "out" };
    for (int i = 0; i < 3; i++) {
        snprintf(text, sizeof(text), "%s/%s", dir, F[i]);
        (void)unlink(text);
    }
    (void)rmdir(dir);
    atomic_store(&g_privilege_drop_complete, true);
    repl_pub_prepare();
    rcu_aux_thread_pin();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool up;
    int64_t news = 0;
    ctl_kcr_t f;
    if (size > 20000) return 0;
    if (!up) server();
    up = true;
    /* the parser alone, at a buffer that ends where the octets end */
    uint8_t *const p = malloc(size + 1);
    MUST(p);
    memcpy(p, data, size);
    const int k = ctl_kcr_next(p, size, CTL_KCR_DAEMON, size & 1, &f);
    MUST(k <= (int)size && (k <= 0 || (f.type != CTL_KCR_WANT || (f.zone >= p && f.zone + f.zone_len <= p + k))));
    if (k > 1) MUST(ctl_kcr_next(p, (size_t)k - 1, CTL_KCR_DAEMON, size & 1, &f) == 0);
    free(p);
    D = data;
    N = size;
    g_nin = g_nout = g_room = 0;
    g_eof = false;
    g_wants = 0;
    memset(&O, 0, sizeof(O));
    g_ms = 0;
    M.in = 3;
    M.out = 4;
    (void)link_take();
    g_worked = f_mono();
    while (!L.over) step(&news);
    link_close();
    krs_reader_free(O.r);
    rcu_aux_read_lock();
    for (int i = 0; i < 3; i++) {
        static const char *const Z[] = { "a.test.", "big.test.", "out.test." };
        const zone_db_entry_t *const e = snapshot_get_zone_in_view(acquire_zone_snapshot(), "__default__", Z[i]);
        const zone_version_t *const v = e ? atomic_load(&e->rcu.active) : NULL;
        MUST(v && atomic_load(&v->xfr_refs) == 0);
    }
    rcu_aux_read_unlock();
    return 0;
}
