/*
 * test_repl_pub.c - the thread of the feeds in the Backend (src/server/xfr/dns_repl_pub.c), with real zones, snapshots and configurations.  The test is karidns-ctrl: it holds the other
 * ends of the pipes, and keeps what it is told as karidns-ctrl does.  Also built with TSan.
 */
#define OPENSSL_SUPPRESS_DEPRECATED 1
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static _Atomic int t_no_memory;                  /* the n-th allocation of dns_repl_pub.c from now fails (0: none) */
static bool t_fails(void) {
    int n = atomic_load(&t_no_memory);
    return n > 0 && atomic_fetch_sub(&t_no_memory, 1) == 1;
}
static void *t_malloc(size_t n) { return t_fails() ? NULL : malloc(n); }
static void *t_calloc(size_t k, size_t n) { return t_fails() ? NULL : calloc(k, n); }
static char *t_strdup(const char *s) { return t_fails() ? NULL : strdup(s); }
#define REPL_STALL_MS 700
static atomic_int t_wait = 600, t_unseen = 30000;
#define UNSEEN_MS atomic_load(&t_unseen)
#define RELAY_WAIT_MS atomic_load(&t_wait)
#define KEEP_BYTES 3000000
#define DIFFS_BYTES 20000
#define REPL_NEWS_MS 40
static atomic_int t_late = 400;
#define REPL_LATE_MS atomic_load(&t_late)
/* (the headers first: they use the functions too) */
#include "dns_server_internal.h"
#include "dns_snapshot_rcu.h"
#include "dns_utils.h"
#include "dns_wire.h"
#include "dns_zone_krs.h"
#include "dns_zone_settings.h"
#define malloc t_malloc
#define calloc t_calloc
#undef strdup
#define strdup t_strdup
static _Atomic time_t t_wall;                    /* somebody has set the clock by so much */
#define time(p) (time(p) + atomic_load(&t_wall))
static atomic_int t_read_ms;                      /* the next zone takes so long to be read */
static krs_image_t *t_image_new(const zone_image_t *img, const krs_image_opts_t *o) {
    const int ms = atomic_exchange(&t_read_ms, 0);
    if (ms) usleep((useconds_t)ms * 1000);
    return krs_image_new(img, o);
}
static atomic_uint t_looks;                       /* so often somebody asked whether o.test. has expired */
static int t_expiry(server_config_t *cfg, zone_db_entry_t *e) {
    if (strcmp(e->domain, "o.test.") == 0) atomic_fetch_add(&t_looks, 1);
    return zone_expiry_state(cfg, e);
}
/* The thread rests when it has nothing to do: so many times to the end.  And it can be held there, so that it sees two things at once */
static atomic_uint t_rests;
static atomic_bool t_hold, t_held;
static int t_poll(struct pollfd *p, nfds_t n, int ms) {
    const bool rests = n == 1 && ms == REPL_NEWS_MS;
    while (rests && atomic_load(&t_hold)) {
        atomic_store(&t_held, true);
        usleep(1000);
    }
    atomic_store(&t_held, false);
    const int r = poll(p, n, ms);
    if (rests && r == 0) atomic_fetch_add(&t_rests, 1);
    return r;
}
static atomic_int t_diff;                         /* 1: the next difference waits before its first record, 2: it does so now, 3: it goes on */
static krs_rc_t t_diff_make(krs_src_t *a, krs_src_t *b, const uint8_t from[KRS_ID_LEN], const uint8_t to[KRS_ID_LEN], krs_sink_fn sink, void *ud, uint64_t *size, const char **why) {
    int is = 1;
    if (atomic_compare_exchange_strong(&t_diff, &is, 2)) {
        while (atomic_load(&t_diff) == 2) usleep(1000);
        usleep(100000);                          /* (it has worked for so long, and is to rest) */
    }
    return krs_diff_make(a, b, from, to, sink, ud, size, why);
}
#define krs_diff_make t_diff_make
#define poll t_poll
#define krs_image_new t_image_new
#define zone_expiry_state t_expiry
#include "../src/server/xfr/dns_repl_pub.c"
#undef poll
#undef krs_diff_make
#undef krs_image_new
#undef zone_expiry_state
#undef time
#undef malloc
#undef calloc
#undef strdup
#include "ctl_test.h"
#include "sweep_watchdog.h"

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
static _Atomic bool t_queries;                   /* do any come? */
static bool t_give_way(struct long_work *w) { (void)w; return atomic_load(&t_queries); }
void queries_watch(struct long_work *w) { w->give_way = t_give_way; }
void dec_tcp_clients(void) {}
void inc_tcp_clients(void) {}
size_t resolve_ip_port_to_sockaddr(const char *ip, int port, struct sockaddr_storage *out) { (void)ip; (void)port; (void)out; return 0; }

static pthread_mutex_t g_log_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_log[200000];
void syslog(int priority, const char *format, ...) {
    char b[600];
    va_list ap;
    (void)priority;
    va_start(ap, format);
    vsnprintf(b, sizeof(b), format, ap);
    va_end(ap);
    if (!strstr(b, "[CTRL]")) return;
    pthread_mutex_lock(&g_log_mu);
    const size_t n = strlen(g_log);
    snprintf(g_log + n, sizeof(g_log) - n, "%s\n", b);
    pthread_mutex_unlock(&g_log_mu);
}
static unsigned logged(const char *what) {
    unsigned n = 0;
    pthread_mutex_lock(&g_log_mu);
    for (const char *p = g_log; (p = strstr(p, what)); p++) n++;
    pthread_mutex_unlock(&g_log_mu);
    return n;
}
static bool wait_log(const char *what, unsigned n) {
    for (int i = 0; i < 2000; i++) {
        if (logged(what) >= n) return true;
        usleep(5000);
    }
    return false;
}

/* --- what this server takes from others: a stand-in of dns_repl_sub.c, with the manifests of repl_world.h --- */
#include "repl_world.h"
#undef ZONES
static struct {
    pthread_mutex_t mu;
    bool on;
    int refs;                                    /* that kd-repl holds */
    repl_relay_t r;
} Y = { .mu = PTHREAD_MUTEX_INITIALIZER };
static repl_manifest_t *y_old[64];
static int y_nold;
bool repl_relay_get(const char *view, const char *feed, repl_relay_t *out) {
    CHECK(strcmp(view, "__default__") == 0 && strcmp(feed, "from") == 0);
    pthread_mutex_lock(&Y.mu);
    const bool on = Y.on;
    if (on) *out = Y.r, Y.refs++;
    pthread_mutex_unlock(&Y.mu);
    return on;
}
void repl_relay_drop(repl_relay_t *r) {
    pthread_mutex_lock(&Y.mu);
    CHECK(r->manifest && --Y.refs >= 0);
    pthread_mutex_unlock(&Y.mu);
    memset(r, 0, sizeof(*r));
}
/* what U[0] has now is in force; confirmed so many seconds ago */
static void y_manifest(unsigned age) {
    const char *why;
    const uint8_t *id;
    repl_pending_t *p;
    manifest(&U[0]);
    CHECK(repl_pending_new(U[0].id, U[0].root, U[0].root_len, NULL, NULL, &p, &why) == REPL_OK);
    for (int k; (k = repl_pending_missing(p, 0, &id)) >= 0;) CHECK(repl_pending_bucket(p, (unsigned)k, U[0].bucket[k].p, U[0].bucket[k].n, 1000, 2000, &why) == REPL_OK);
    repl_manifest_t *const m = repl_pending_done(p);
    CHECK(m && y_nold < 64);
    y_old[y_nold++] = m;                         /* (freed at the end) */
    pthread_mutex_lock(&Y.mu);
    Y.on = true;
    Y.r.manifest = m;
    Y.r.state++;
    Y.r.confirmed = dns_mono_ms() - (int64_t)age * 1000;
    pthread_mutex_unlock(&Y.mu);
}
/* every zone was confirmed again, and none is older against the others than it was: dns_repl_sub.c gives the same state then */
static void y_again(void) {
    pthread_mutex_lock(&Y.mu);
    Y.r.confirmed = dns_mono_ms();
    pthread_mutex_unlock(&Y.mu);
}
static void y_confirmed(unsigned age) {
    pthread_mutex_lock(&Y.mu);
    Y.r.state++;
    Y.r.confirmed = dns_mono_ms() - (int64_t)age * 1000;
    pthread_mutex_unlock(&Y.mu);
}

/* --- the server ------------------------------------------------------------------------------------------------------------------------------------------------- */
static char g_dir[128];

static void zone_file(const char *file, const char *zone, unsigned serial, unsigned records) {
    char p[300];
    snprintf(p, sizeof(p), "%s/%s", g_dir, file);
    FILE *const f = fopen(p, "w");
    CHECK(f);
    fprintf(f, "$ORIGIN %s\n$TTL 300\n@ SOA ns1 h %u 3600 600 86400 60\n@ NS ns1\nns1 A 192.0.2.1\n", zone, serial);
    for (unsigned i = 0; i < records; i++) fprintf(f, "n%u TXT \"%016llx%016llx\"\n", i, (unsigned long long)t_rand(), (unsigned long long)t_rand());
    fclose(f);
}

#define RC "options { remote-control { listen-on { 192.0.2.1; }; user \"p3\"; tx-user \"p4\"; }; };\n"
static uint64_t g_gen;
/* A reload: the configuration is in force first, then the snapshot is made.  Old configurations stay: the thread may read them */
static server_config_t *conf_new(const char *fmt, va_list ap) {
    char text[16384];
    vsnprintf(text, sizeof(text), fmt, ap);
    server_config_t *const c = calloc(1, sizeof(*c));
    CHECK(c && parse_named_conf(text, c) == 0);
    c->generation = c->rules_gen = ++g_gen;
    return c;
}
static server_config_t *conf_only(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    server_config_t *const c = conf_new(fmt, ap);
    va_end(ap);
    (void)rcu_writer_publish(&g_config_db.active, c);
    return c;
}
/* as the control thread does it: the configuration comes into force with its zones */
static void in_force_now(server_config_t *c, bool published) { if (published) (void)rcu_writer_publish(&g_config_db.active, c); }
static void conf_reload(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    server_config_t *const c = conf_new(fmt, ap);
    va_end(ap);
    repl_pub_reload(true);
    CHECK(rebuild_zone_db_in_force(c, true, NULL, 0, in_force_now, true) >= 0 && acquire_config_snapshot() == c);
    repl_pub_reload(false);
    repl_pub_config();
}
#define conf(...) conf_reload(__VA_ARGS__)

static zone_db_entry_t *entry_of(const char *view, const char *zone) {
    zone_db_entry_t *const e = snapshot_get_zone_in_view(acquire_zone_snapshot(), view, zone);
    CHECK(e);
    return e;
}
static void reload_zone(const char *view, const char *zone) { CHECK(reload_master_zone(entry_of(view, zone), find_zone_config_in_view(acquire_config_snapshot(), view, zone)) == RELOAD_OK); }
static int pins(const char *view, const char *zone) { return (int)atomic_load(&atomic_load(&entry_of(view, zone)->rcu.active)->xfr_refs); }
static bool unpinned(const char *view, const char *zone) {
    for (int i = 0; i < 2000 && pins(view, zone); i++) usleep(5000);
    return pins(view, zone) == 0;
}

/* the id that the zone has to have: as karicheck computes it.  data: the view that has the data (a zone of the database here has it from another view) */
static atomic_bool b_odd;                         /* a.test. has the settings of a version that is being installed, until its data has been taken: then that has failed, and they are taken back */
static zone_ext_shared_t *b_settings(const char *zone) {      /* one zone of the database has settings; the others have none.  Nobody may transfer either */
    char err[200];
    if (atomic_load(&b_odd) && strcmp(zone, "a.test.") == 0) return db_settings_parse("zone-udp-bufsize 1300;", 22, err, sizeof(err));
    return strcmp(zone, "big.test.") == 0 ? db_settings_parse("zone-udp-bufsize 1400;", 22, err, sizeof(err)) : NULL;
}
static uint64_t want_of(const char *view, const char *data, const char *zone, uint8_t id[KRS_ID_LEN]) {
    static char text[KARIDNS_SETTINGS_MAX + 1], canon[KARIDNS_SETTINGS_MAX + 1];
    char err[200];
    server_config_t *const c = acquire_config_snapshot();
    zone_ext_shared_t *const sh = data == view ? NULL : b_settings(zone);
    zone_config_t *const own = data == view ? NULL : db_zone_config_new(zone, sh);
    const zone_config_t *const z = own ? own : find_zone_config_in_view(c, view, zone);
    const char *why;
    uint64_t size = 0;
    const size_t n = zone_settings_render_in_view(c, z, view, false, text, sizeof(text));
    krs_image_opts_t o = { .apex = zone, .settings = canon, .conf_tags = { c->location_tags, c->ecs_tags }, .conf_tag_count = { c->location_tag_count, c->ecs_tag_count } };
    o.settings_len = zone_settings_canonical(text, n, NULL, 0, canon, sizeof(canon), err, sizeof(err));
    CHECK(o.settings_len != (size_t)-1 && (!own || (strstr(canon, "allow-transfer { none; };") && !strstr(canon, "zone-udp-bufsize 1400;") == !sh)));
    if (own) free_zone_config(own);
    if (sh) zone_ext_shared_unref(sh);
    const zone_version_t *const v = atomic_load(&entry_of(data, zone)->rcu.active);
    if (!v || !v->image) printf("%s has no data\n", zone);
    CHECK(v && v->image && krs_image_id(v->image, &o, id, &size, &why) == KRS_OK);
    return size;
}
static uint64_t want_id(const char *view, const char *zone, uint8_t id[KRS_ID_LEN]) { return want_of(view, view, zone, id); }

/* --- karidns-ctrl ------------------------------------------------------------------------------------------------------------------------------------------------- */
#define KNOWN 4000
typedef struct { bool in, there, old, diff; uint8_t from[48]; uint64_t dsize; uint32_t age, serial; uint64_t size; uint8_t id[KRS_ID_LEN]; char name[80]; } known_t;
static struct {
    int in, out;
    uint8_t *b;
    size_t len, used;
    bool greeted;
    ctl_kcr_t f;
    unsigned nfeeds, npend, wholes, lists;
    char feed[16][64], pend[16][64], peer[16][64];
    uint64_t def[16], pdef[16];                  /* the definitions */
    unsigned peers[16];
    known_t z[16][KNOWN];
    unsigned said[16], whole[16], gone[16];      /* ZONE and GONE frames, COMPLETE frames; GONE frames */
    unsigned diffs[16];
    unsigned aged[16], olds[16];                 /* AGE frames, OLD frames */
    uint32_t age[16];
    bool open[16], ages[16];                     /* a set is being said; and its ages came already */
    int64_t when[16];                            /* the moment that the age means; 0: there is none */
} D;

static void hands(void) {                        /* new pipes for the Backend */
    int a[2], b[2];
    CHECK(pipe2(a, O_NONBLOCK) == 0 && pipe2(b, O_NONBLOCK) == 0);
    uint8_t *const buf = D.b ? D.b : malloc(2 * CTL_KCR_MAX);
    memset(&D, 0, sizeof(D));
    D.b = buf;
    D.in = a[0];
    D.out = b[1];
    repl_pub_feed(b[0], a[1]);
}
static void drop(void) {
    close(D.in);
    close(D.out);
}
static void send_out(size_t (*mk)(uint8_t *), const uint8_t *p, size_t n) {
    uint8_t b[64];
    if (mk) p = b, n = mk(b);
    CHECK(write(D.out, p, n) == (ssize_t)n);
}

static const char *const *g_first;               /* these zones of feed 0 are older than the others: no younger age of the feed comes before all of them were said */
static known_t *known(unsigned feed, const char *name) {
    for (int i = 0; i < KNOWN; i++) if (D.z[feed][i].in && strcmp(D.z[feed][i].name, name) == 0) return &D.z[feed][i];
    return NULL;
}
static void take(void) {
    ctl_kcr_t *const f = &D.f;
    char name[DNS_NAME_TEXT_SIZE] = "";
    size_t next;
    if (f->type == CTL_KCR_ZONE || f->type == CTL_KCR_GONE) {
        CHECK(f->feed < D.nfeeds && expand_wire_name_to_buffer(f->zone, f->zone_len, 0, &next, name, sizeof(name)) > 0);
        known_t *k = known(f->feed, name);
        D.said[f->feed]++;
        if (f->type == CTL_KCR_GONE) {
            CHECK(k && !D.ages[f->feed]);        /* only what was there goes */
            D.open[f->feed] = true;
            D.gone[f->feed]++;
            k->in = false;
            return;
        }
        for (int i = 0; !k && i < KNOWN; i++) if (!D.z[f->feed][i].in) k = &D.z[f->feed][i];
        CHECK(k);
        CHECK(!D.ages[f->feed]);                 /* (the ages of a set stand behind its last zone) */
        D.open[f->feed] = true;
        *k = (known_t){ .in = true, .there = f->state == 0, .old = k->in && k->old && f->state == 0, .age = k->age, .serial = f->serial, .size = f->size };
        snprintf(k->name, sizeof(k->name), "%.79s", name);
        memcpy(k->id, f->id, KRS_ID_LEN);
    } else if (f->type == CTL_KCR_FEED) {
        CHECK(f->feed == D.npend);
        D.pdef[D.npend] = f->def;
        snprintf(D.pend[D.npend++], 64, "%s", f->name);
        D.peers[f->feed] = f->npeers;
        ctl_kcr_peer(f, 0, D.peer[f->feed]);
    } else if (f->type == CTL_KCR_FEEDS_ARE) {
        CHECK(f->feed == D.npend);
        for (unsigned i = 0; i < 16; i++) {
            if (i >= D.npend) D.pend[i][0] = '\0';
            if (strcmp(D.pend[i], D.feed[i]) != 0 || D.def[i] != D.pdef[i]) memset(D.z[i], 0, sizeof(D.z[i])), D.whole[i] = 0, D.when[i] = 0;
            memcpy(D.feed[i], D.pend[i], 64);
            D.def[i] = D.pdef[i];
        }
        D.nfeeds = D.npend;
        D.npend = 0;
        D.lists++;
    } else if (f->type == CTL_KCR_AGE) {
        CHECK(f->feed < D.nfeeds);
        D.age[f->feed] = f->age;
        for (const char *const *z = f->feed == 0 && f->age < 80 ? g_first : NULL; z && *z; z++) {
            const known_t *const k = known(0, *z);
            if (!k || !k->old) printf("age %u, and nothing was said of %s\n", f->age, *z);
            CHECK(k && k->old);
        }
        const int64_t when = f->age && f->age != CTL_AGE_NONE ? dns_mono_ms() - (int64_t)f->age * 1000 : 0;
        /* (a relay gives on what the test says; the moment of every other feed never goes back: only rounding, and the way) */
        if (when && D.when[f->feed] && strcmp(D.feed[f->feed], "on") != 0 && when < D.when[f->feed] - 1500) {
            printf("the age of feed %u goes back by %lld ms\n", f->feed, (long long)(D.when[f->feed] - when));
            CHECK(!"the age");
        }
        D.when[f->feed] = when;
        D.aged[f->feed]++;
        D.ages[f->feed] = D.open[f->feed];
    } else if (f->type == CTL_KCR_DIFF) {
        char name[256];
        size_t next;
        CHECK(f->feed < D.nfeeds && expand_wire_name_to_buffer(f->zone, f->zone_len, 0, &next, name, sizeof(name)) > 0);
        known_t *const k = known(f->feed, name);
        CHECK(k && k->there && (f->size ? memcmp(f->id, k->id, 48) == 0 : k->diff));      /* (it leads to the version that was said last) */
        k->diff = f->size != 0;
        k->dsize = f->size;
        if (f->size) memcpy(k->from, f->has, 48);
        D.diffs[f->feed]++;
    } else if (f->type == CTL_KCR_OLD) {
        char name[256];
        size_t next;
        CHECK(f->feed < D.nfeeds && expand_wire_name_to_buffer(f->zone, f->zone_len, 0, &next, name, sizeof(name)) > 0);
        known_t *const k = known(f->feed, name);
        CHECK(k && k->there && (f->state || k->old));
        k->old = f->state;
        k->age = f->age;
        D.olds[f->feed]++;
        D.ages[f->feed] = D.open[f->feed];
    } else if (f->type == CTL_KCR_COMPLETE) {
        CHECK(f->feed < D.nfeeds);
        D.open[f->feed] = D.ages[f->feed] = false;
        D.whole[f->feed]++;
    }
}

/* The next frame within ms: 1; 0: none came; -1: the connection has ended */
static int frame(int ms) {
    memmove(D.b, D.b + D.used, D.len - D.used);
    D.len -= D.used;
    D.used = 0;
    for (const int64_t end = dns_mono_ms() + ms;;) {
        const int n = ctl_kcr_next(D.b, D.len, CTL_KCR_BACKEND, !D.greeted, &D.f);
        CHECK(n >= 0);
        if (n > 0) {
            D.used = (size_t)n;
            if (!D.greeted) CHECK(D.f.type == CTL_KCR_HELLO && D.f.version == CTL_KCR_VERSION);
            D.greeted = true;
            take();
            if (D.f.type == CTL_KCR_AGE) return frame((int)(end > dns_mono_ms() ? end - dns_mono_ms() : 0));      /* (it comes all the time) */
            return 1;
        }
        const int64_t left = end - dns_mono_ms();
        struct pollfd p = { .fd = D.in, .events = POLLIN };
        if (left <= 0 || poll(&p, 1, (int)left) <= 0) return 0;
        const ssize_t k = read(D.in, D.b + D.len, 2 * CTL_KCR_MAX - D.len);
        if (k == 0) return -1;
        if (k > 0) D.len += (size_t)k;
    }
}
/* until feed i has had n COMPLETE */
static void whole_at(unsigned i, unsigned n, int line) {
    while (D.whole[i] < n) {
        const int r = frame(20000);
        if (r != 1) printf("whole(%u, %u) of line %d: %d\n", i, n, line, r);
        CHECK(r == 1);
    }
}
#define whole(i, n) whole_at(i, n, __LINE__)
#define quiet() do { const int r_ = frame(5 * REPL_NEWS_MS); if (r_) printf("frame %d type %u feed %u\n", r_, D.f.type, D.f.feed); CHECK(r_ == 0); } while (0)
static void ended(void) {
    int r;
    while ((r = frame(20000)) == 1) { }
    CHECK(r == -1);
}
static bool right(unsigned feed, const char *view, const char *zone) {
    uint8_t id[KRS_ID_LEN];
    const known_t *const k = known(feed, zone);
    const uint64_t size = want_id(view, zone, id);
    return k && k->there && k->size == size && memcmp(k->id, id, sizeof(id)) == 0;
}
static unsigned count(unsigned feed) {
    unsigned n = 0;
    for (int i = 0; i < KNOWN; i++) n += D.z[feed][i].in;
    return n;
}

static uint64_t g_token;
static void ask_has(unsigned feed, const char *zone, const uint8_t *has) {
    static const uint8_t id[48];
    uint8_t b[CTL_KCR_WANT_MAX], w[256];
    const size_t n = (size_t)write_uncompressed_name_ext(w, 0, sizeof(w), zone, true);
    send_out(NULL, b, ctl_kcr_put_want(b, ++g_token, (uint16_t)feed, w, n, id, has));
}
static void ask(unsigned feed, const char *zone) { ask_has(feed, zone, NULL); }
static void cancel(uint64_t token) {
    uint8_t b[32];
    send_out(NULL, b, ctl_kcr_put_cancel(b, token));
}
/* The stream until its END; the status of that.  The octets are a stream with the id of the END */
static buf_t g_stream;                           /* its octets */
static uint8_t g_kind;
static uint32_t g_age;                           /* that of the version (BEGIN) */
static uint8_t stream(uint8_t id[KRS_ID_LEN]) {
    g_stream.n = 0;
    krs_reader_t *const r = krs_reader_new(false);
    bool begun = false;
    uint64_t size = 0;
    for (;;) {
        CHECK(frame(20000) == 1);
        if (D.f.type != CTL_KCR_BEGIN && D.f.type != CTL_KCR_DATA && D.f.type != CTL_KCR_END) continue;
        CHECK(D.f.token == g_token);
        if (D.f.type == CTL_KCR_END) break;
        CHECK((D.f.type == CTL_KCR_BEGIN) == !begun);
        begun = true;
        if (D.f.type == CTL_KCR_BEGIN) {
            g_kind = D.f.kind;
            g_age = D.f.age;
            continue;
        }
        (void)buf_sink(&g_stream, D.f.data, D.f.len);
        if (g_kind == CTL_KCR_KRD1) {
            size += D.f.len;
            continue;
        }
        krs_item_t it;
        krs_rc_t rc;
        size += D.f.len;
        krs_reader_feed(r, D.f.data, D.f.len);
        while ((rc = krs_reader_next(r, &it)) == KRS_OK) { }
        CHECK(rc == KRS_MORE);
    }
    const uint8_t status = D.f.state;
    CHECK(begun || status != CTL_KCR_OK);
    if (status == CTL_KCR_OK && g_kind == CTL_KCR_KRD1) CHECK(D.f.size == size && memcpy(id, D.f.id, KRS_ID_LEN));
    else if (status == CTL_KCR_OK) CHECK(krs_reader_finish(r, id) == KRS_OK && D.f.size == size && memcmp(D.f.id, id, KRS_ID_LEN) == 0);
    krs_reader_free(r);
    return status;
}

/* --- the database: a list of names.  A zone in it has the data of the zone of the same name in the view "src" ---------------------------------------------------------- */
typedef struct { char name[24]; int what; uint64_t key; } b_zone_t;
static struct {
    pthread_mutex_t mu;
    b_zone_t z[KNOWN];
    int n;
    uint64_t token;
    const char *why;
    atomic_int broken;                               /* the walk cannot read the record after so many */
    atomic_int walks, change;                         /* that have begun; the n-th piece from now: a batch comes in the middle */
    atomic_int later, bad;                            /* so many of the next bodies are not there now, or cannot be used */
    atomic_bool no_b;                                 /* without b.test */
    atomic_bool tried, nowhere;                       /* the stored copies of secondaries; a secondary zone is not in memory yet */
    atomic_bool slow;                                 /* a look takes a millisecond, as with 100,000 zones they take one all together */
    atomic_uint looks[200];                           /* so often the data of s0.test. to s199.test. was taken, which a look does only when the zone has changed */
} B = { .mu = PTHREAD_MUTEX_INITIALIZER, .token = 1, .tried = true };

static const char *b_state(const char *view, uint64_t *token) {
    (void)view;
    pthread_mutex_lock(&B.mu);
    const char *const why = B.why;
    *token = B.token;
    pthread_mutex_unlock(&B.mu);
    return why;
}
static int b_walk(repl_db_cursor_t *cur, const char *view, repl_db_fn fn, void *ud) {
    int r = 1;
    CHECK(strcmp(view, "db") == 0);
    pthread_mutex_lock(&B.mu);
    B.walks += cur->zid == 0;
    if (B.change > 0 && --B.change == 0) B.token++;
    for (int i = 0; i < 300 && r == 1; i++) {
        const uint32_t at = cur->zid++;
        if (at == 0 && !B.no_b) fn(ud, "b.test.", true, 99, 0);      /* (a zone { } has this name) */
        if ((int)at >= B.n) r = 0;
        else if (B.broken && (int)at == B.broken) r = -1;
        else fn(ud, B.z[at].name, B.z[at].what, B.z[at].key, 1000 - at), fn(ud, B.z[at].name, false, 0, 0);      /* (the first word counts) */
    }
    pthread_mutex_unlock(&B.mu);
    return r;
}
static int b_one(const char *view, const char *zone, uint64_t *key, zone_ext_shared_t **sh) {
    int r = -1;
    (void)view;
    *key = 0;
    *sh = b_settings(zone);
    if (B.slow) usleep(1000);
    pthread_mutex_lock(&B.mu);
    for (int i = 0; i < B.n; i++) if (strcmp(B.z[i].name, zone) == 0) r = B.z[i].what, *key = B.z[i].key;
    pthread_mutex_unlock(&B.mu);
    return r;
}
static int b_body(const char *view, const char *zone, repl_db_body_t *b) {
    (void)view;
    memset(b, 0, sizeof(*b));
    pthread_mutex_lock(&B.mu);
    const int r = B.later > 0 && B.later-- ? -1 : B.bad > 0 && B.bad-- ? 0 : 1;
    pthread_mutex_unlock(&B.mu);
    unsigned no;
    if (sscanf(zone, "s%u.test.", &no) == 1 && no < 200) atomic_fetch_add(&B.looks[no], 1);
    if (r != 1) return r;
    rcu_aux_read_lock();
    b->entry = entry_of("src", zone);
    xfr_entry_hold(b->entry);
    b->ver = atomic_load(&b->entry->rcu.active);
    atomic_fetch_add(&b->ver->xfr_refs, 1);
    b->img = b->ver->image;
    b->stored = b;                               /* (it is paced as what comes from the store) */
    if (strcmp(zone, "a.test.") == 0) atomic_store(&b_odd, false);
    rcu_aux_read_unlock();
    return 1;
}
static void b_drop(repl_db_body_t *b) {
    atomic_fetch_sub(&b->ver->xfr_refs, 1);
    xfr_entry_release(b->entry);
    memset(b, 0, sizeof(*b));
}
static zone_db_entry_t *b_secondary(const char *view, const char *zone) {
    CHECK(strcmp(view, "db") == 0);
    if (B.nowhere) return NULL;
    rcu_aux_read_lock();
    zone_db_entry_t *const e = snapshot_get_zone_in_view(acquire_zone_snapshot(), "src", zone);
    if (e) xfr_entry_hold(e);
    rcu_aux_read_unlock();
    return e;
}
static bool b_restored(void) { return B.tried; }
static const repl_db_ops_t B_OPS = { b_state, b_walk, b_one, b_body, b_drop, b_secondary, b_restored };

/* as the ingest thread says it: the names are those of a job, which ends then */
static void job_published(const char *view, const char *zone) {
    char v[32], z[64];
    snprintf(v, sizeof(v), "%s", view);
    snprintf(z, sizeof(z), "%s", zone);
    published(v, z);
    memset(v, 'x', sizeof(v) - 1);
    memset(z, 'x', sizeof(z) - 1);
}
static void b_set(const char *name, int what, uint64_t key) {
    int i = 0;
    pthread_mutex_lock(&B.mu);
    while (i < B.n && strcmp(B.z[i].name, name) != 0) i++;
    if (i == B.n) B.n++;
    CHECK(B.n <= KNOWN);
    snprintf(B.z[i].name, sizeof(B.z[i].name), "%s", name);
    B.z[i].what = what;
    B.z[i].key = key;
    pthread_mutex_unlock(&B.mu);
}
static void b_del(const char *name) {
    pthread_mutex_lock(&B.mu);
    for (int i = 0; i < B.n; i++) if (strcmp(B.z[i].name, name) == 0) B.z[i] = B.z[--B.n];
    pthread_mutex_unlock(&B.mu);
}
static void b_batch(const char *why) {           /* one ends, or (why) is under way */
    pthread_mutex_lock(&B.mu);
    B.why = why;
    B.token++;
    pthread_mutex_unlock(&B.mu);
}
static bool right_db(unsigned feed, const char *zone) {
    uint8_t id[KRS_ID_LEN];
    const known_t *const k = known(feed, zone);
    const uint64_t size = want_of("db", "src", zone, id);
    return k && k->there && k->size == size && memcmp(k->id, id, sizeof(id)) == 0;
}

/* --- the tests ------------------------------------------------------------------------------------------------------------------------------------------------------ */

#define ZONES "zone \"a.test\" { type master; file \"%s/a\"; allow-transfer { none; }; allow-query { 192.0.2.0/24; }; }; zone \"B.test\" { type primary; file \"%s/b\"; }; zone \"lost.test\" { type master; file \"%s/lost\"; allow-query { any; }; };" \
              "zone \"big.test\" { type master; file \"%s/big\"; }; zone \"s.test\" { type slave; masters { 192.0.2.9; }; };\n"
#define DIRS g_dir, g_dir, g_dir, g_dir
#define TWO "publish-feed \"all\" { peers { r1; r2; }; }; publish-feed \"some\" { peers { r2; }; zones { \"b.test\"; }; };\n"

static void state(void) {                        /* docs/karidns.md "publish-feed": every reason by itself, and what the token does */
    uint64_t t, u;
    const char *const V = "__default__";
#define SAYS(what) do { const char *const w_ = repl_set_state(V, &t); CHECK(w_ && strstr(w_, what)); } while (0)
    SAYS("the start is not over");
    server_config_t *const c = conf_only(RC ZONES, DIRS);
    SAYS("the start is not over");
    CHECK(rebuild_zone_db_from_config(c, true) >= 0);
    SAYS("the start is not over");               /* (the sandbox is not there yet) */
    atomic_store(&g_privilege_drop_complete, true);
    CHECK(!repl_set_state(V, &t) && !repl_set_state(V, &u) && t == u && t);
    repl_pub_reload(true);
    SAYS("a reload is under way");
    repl_pub_reload(false);
    CHECK(!repl_set_state(V, &t) && repl_set_state("nobody", &t));
    atomic_store(&g_trouble, "out of memory");
    SAYS("out of memory");
    atomic_store(&g_trouble, NULL);
    /* the configuration is in force, and the zones could not be made from it */
    server_config_t *const n = conf_only(RC ZONES, DIRS);
    SAYS("no memory");
    CHECK(rebuild_zone_db_from_config(n, true) >= 0 && !repl_set_state(V, &t) && t != u);      /* another token */
    server_config_t *const d = conf_only("options { database { driver sqlite3; database-file \"/x\"; loader-user \"l\"; }; };\nview \"v\" { }; view \"w\" { database none; };");
    B.why = "no list";
    CHECK(rebuild_zone_db_from_config(d, true) >= 0 && !repl_set_state("w", &t) && strcmp(repl_set_state("v", &t), "no list") == 0);
    B.why = NULL;
    CHECK(!repl_set_state("v", &t) && !repl_set_state("v", &u) && t == u);
    B.token++;
    CHECK(!repl_set_state("v", &u) && t != u && !repl_set_state("w", &t) && t == d->generation);
#undef SAYS
}

static void hands_before(void) {                 /* pipes that nobody takes: there is no feed, and no thread.  Newer ones close them */
    conf(RC ZONES, DIRS);
    CHECK(!g_started);
    hands();
    const int in = D.in, out = D.out;
    hands();
    uint8_t b;
    CHECK(read(in, &b, 1) == 0 && write(out, "x", 1) == -1 && errno == EPIPE);
    close(in);
    close(out);
    CHECK(read(D.in, &b, 1) == -1 && errno == EAGAIN);
    /* the thread cannot be started; the next reload can */
    atomic_store(&t_no_memory, 1);
    conf(RC ZONES TWO, DIRS);
    CHECK(!g_started && logged("(ctrl.feed.incomplete) the thread of the feeds cannot be started") == 1);
}

static void first(void) {
    conf(RC ZONES TWO, DIRS);
    CHECK(g_started);
    send_out(ctl_kcr_put_hello, NULL, 0);
    whole(0, 1);
    whole(1, 1);
    CHECK(D.nfeeds == 2 && strcmp(D.feed[0], "all") == 0 && strcmp(D.feed[1], "some") == 0 && D.peers[0] == 2 && D.peers[1] == 1 && strcmp(D.peer[1], "r2") == 0);
    CHECK(count(0) == 4 && count(1) == 1 && right(0, "__default__", "a.test.") && right(0, "__default__", "b.test.") && right(0, "__default__", "big.test.") && right(1, "__default__", "b.test."));
    CHECK(known(0, "lost.test.") && !known(0, "lost.test.")->there && known(0, "a.test.")->serial == 1);
    CHECK(wait_log("'all' has its first complete set: 4 zones, 1 of them unavailable; 2 of them have an allow-query of their own, which does not go with them", 1));
    CHECK(wait_log("'some' has its first complete set: 1 zone, 0 of them unavailable", 1) && logged("allow-query") == 1);      /* (nothing is said of it where there is none) */
    quiet();
}

static void news(void) {
    const unsigned s = D.said[0];
    zone_file("b", "b.test.", 1, 7);             /* the serial stays */
    reload_zone("__default__", "b.test.");
    whole(0, 2);
    whole(1, 2);
    CHECK(right(0, "__default__", "b.test.") && right(1, "__default__", "b.test.") && D.said[0] == s + 1 && D.said[1] == 2);
    /* the same content published again: the same id.  Names that are in no feed are nothing.  More names than the buffer holds: every zone is looked at */
    reload_zone("__default__", "b.test.");
    whole(0, 3);
    whole(1, 3);
    CHECK(right(0, "__default__", "b.test."));
    published("nosuchview", "b.test.");
    published("__default__", "other.test.");
    quiet();
    zone_file("a", "a.test.", 2, 3);
    zone_published_hook(NULL);                   /* the notice of this one is lost */
    reload_zone("__default__", "a.test.");
    zone_published_hook(published);
    quiet();
    for (int i = 0; i < 5000; i++) published("__default__", "a-name-that-is-not-there.test.");
    whole(0, 4);
    CHECK(right(0, "__default__", "a.test.") && known(0, "a.test.")->serial == 2 && D.said[1] == 3);
    /* the file is there now */
    zone_file("lost", "lost.test.", 9, 1);
    reload_zone("__default__", "lost.test.");
    whole(0, 5);
    CHECK(right(0, "__default__", "lost.test."));
    /* a reload has the new version in place, and the configuration that it belongs to is not in force yet: the feeds have the version before (zone_version_for()) */
    zone_db_entry_t *const e = entry_of("__default__", "lost.test.");
    zone_version_t *const before = atomic_load(&e->rcu.active);
    atomic_fetch_add(&before->xfr_refs, 1);
    atomic_store(&zone_x(e)->gate_old, before);
    atomic_store(&zone_x(e)->gate_gen, acquire_config_snapshot()->rules_gen + 1);
    atomic_store(&e->gated, true);
    zone_file("lost", "lost.test.", 10, 2);
    reload_zone("__default__", "lost.test.");
    whole(0, 6);
    CHECK(known(0, "lost.test.")->serial == 9);
    atomic_store(&e->gated, false);
    atomic_fetch_sub(&before->xfr_refs, 1);
    zone_file("lost", "lost.test.", 9, 1);
    reload_zone("__default__", "lost.test.");
    whole(0, 7);
    CHECK(right(0, "__default__", "lost.test."));
}

static void wants(void) {
    uint8_t id[KRS_ID_LEN], is[KRS_ID_LEN];
    ask(0, "big.test.");
    CHECK(stream(id) == CTL_KCR_OK);
    (void)want_id("__default__", "big.test.", is);
    CHECK(memcmp(id, is, sizeof(id)) == 0);
    ask(1, "b.test.");
    CHECK(stream(id) == CTL_KCR_OK);
    ask(1, "a.test.");                           /* in the other feed */
    CHECK(stream(id) == CTL_KCR_NOT_THERE);
    ask(0, "s.test.");
    CHECK(stream(id) == CTL_KCR_NOT_THERE);
    ask(9, "a.test.");
    CHECK(stream(id) == CTL_KCR_NOT_THERE);
    /* cancelled in the middle: it ends, and the next one comes whole.  One that is not there any more is no error */
    ask(0, "big.test.");
    while (D.f.type != CTL_KCR_DATA) CHECK(frame(20000) == 1);
    cancel(g_token - 1);
    cancel(g_token);
    while (D.f.type != CTL_KCR_END) CHECK(frame(20000) == 1);
    CHECK(D.f.state == CTL_KCR_FAILED && unpinned("__default__", "big.test."));
    cancel(g_token);
    ask(0, "a.test.");
    CHECK(stream(id) == CTL_KCR_OK && right(0, "__default__", "a.test.") && memcmp(id, known(0, "a.test.")->id, sizeof(id)) == 0);
}

/* What karidns-ctrl can do wrong: the connection ends, it is said, and the zone is let go; the next one gets everything */
static void again(void) {
    drop();
    hands();
    send_out(ctl_kcr_put_hello, NULL, 0);
    whole(0, 1);
    whole(1, 1);
    CHECK(count(0) == 4 && right(0, "__default__", "a.test.") && right(1, "__default__", "b.test."));
}
static void hostile(void) {
    uint8_t b[64];
    const unsigned n = logged("ctrl.link.broken");
    again();
    ask(0, "big.test.");
    ask(0, "a.test.");                           /* before the END of the first */
    ended();
    CHECK(logged("wants a zone while it gets another one") == 1 && unpinned("__default__", "big.test."));
    again();
    memset(b, 'x', sizeof(b));
    send_out(NULL, b, 20);
    ended();
    again();
    send_out(NULL, b, ctl_kcr_put_complete(b, 0));      /* a frame of the other side */
    ended();
    CHECK(logged("has sent what is no request for a zone") == 2);
    drop();
    hands();
    b[0] = 0;
    const size_t l = ctl_kcr_put_hello(b);
    b[13] = CTL_KCR_VERSION + 1;
    send_out(NULL, b, l);
    ended();
    CHECK(logged("speaks another version of KCR1") == 1);
    drop();
    hands();
    cancel(1);                                   /* before the HELLO */
    ended();
    CHECK(logged("ctrl.link.broken") == n + 5);
}

/* karidns-ctrl ends in the middle of a zone, is replaced by another one, or stops reading */
static void restarts(void) {
    uint8_t id[KRS_ID_LEN];
    const unsigned n = logged("ctrl.link.broken");
    for (int i = 0; i < 20; i++) {
        again();
        ask(0, "big.test.");
        for (int k = i; k > 0; k--) CHECK(frame(20000) == 1);
    }
    again();                                     /* (it closes what stands: a stream was under way) */
    CHECK(unpinned("__default__", "big.test."));
    ask(0, "big.test.");
    while (D.f.type != CTL_KCR_DATA) CHECK(frame(20000) == 1);
    CHECK(pins("__default__", "big.test.") == 1);
    const int in = D.in, out = D.out;            /* the old one is alive when the new pipes come: only the new ones count */
    hands();
    send_out(ctl_kcr_put_hello, NULL, 0);
    whole(0, 1);
    uint8_t b[4096];
    ssize_t k;
    while ((k = read(in, b, sizeof(b))) > 0) { }
    CHECK(k == 0 && write(out, "x", 1) == -1 && errno == EPIPE);
    close(in);
    close(out);
    CHECK(unpinned("__default__", "big.test.") && logged("ctrl.link.broken") == n);
    ask(0, "big.test.");
    CHECK(stream(id) == CTL_KCR_OK);
    /* nothing is read: the zone is held no longer than the limit */
    ask(0, "big.test.");
    while (D.f.type != CTL_KCR_DATA) CHECK(frame(20000) == 1);
    const int64_t t = dns_mono_ms();
    CHECK(wait_log("has taken nothing of a zone for 30 s", 2) && dns_mono_ms() - t >= REPL_STALL_MS - 200 && unpinned("__default__", "big.test."));
    ended();
    /* one that reads slowly gets it */
    again();
    ask(0, "big.test.");
    CHECK(stream(id) == CTL_KCR_OK);
}

static void reloads(void) {
    uint8_t id[KRS_ID_LEN];
    /* only a setting: another id.  A zone has gone, one is new, a peer is another one */
    unsigned s = D.said[1], w = D.whole[0];
    zone_file("c", "c.test.", 5, 2);
    conf(RC "zone \"a.test\" { type master; file \"%s/a\"; }; zone \"b.test\" { type master; file \"%s/b\"; }; zone \"c.test\" { type master; file \"%s/c\"; }; zone \"big.test\" { type master; file \"%s/big\"; };"
         "publish-feed \"all\" { peers { r3; }; }; publish-feed \"some\" { peers { r2; }; zones { \"b.test\"; }; };", DIRS);
    whole(0, w + 1);
    CHECK(count(0) == 4 && !known(0, "lost.test.") && right(0, "__default__", "a.test.") && right(0, "__default__", "c.test.") && D.peers[0] == 1 && strcmp(D.peer[0], "r3") == 0 && D.said[1] == s);
    quiet();
    /* a feed in front: the numbers move, and what has another number is said again */
    conf(RC "zone \"a.test\" { type master; file \"%s/a\"; }; zone \"b.test\" { type master; file \"%s/b\"; }; zone \"c.test\" { type master; file \"%s/c\"; }; zone \"big.test\" { type master; file \"%s/big\"; };"
         "publish-feed \"new\" { peers { r1; }; zones { \"c.test\"; }; }; publish-feed \"all\" { peers { r3; }; };", DIRS);
    while (strcmp(D.feed[0], "new") != 0) CHECK(frame(20000) == 1);
    whole(0, 1);
    whole(1, 1);
    CHECK(D.nfeeds == 2 && count(0) == 1 && count(1) == 4 && right(0, "__default__", "c.test.") && right(1, "__default__", "a.test."));
    ask(0, "a.test.");
    CHECK(stream(id) == CTL_KCR_NOT_THERE);
    /* views: the zone of the same name in another view is another one */
    zone_file("a2", "a.test.", 77, 4);
    conf(RC "view \"one\" { match-clients { 192.0.2.1; }; zone \"a.test\" { type master; file \"%s/a\"; }; publish-feed \"new\" { peers { r1; }; }; };"
         "view \"two\" { zone \"a.test\" { type master; file \"%s/a2\"; }; publish-feed \"all\" { peers { r3; }; }; };", g_dir, g_dir);
    const uint64_t d0 = D.def[0], d1 = D.def[1];
    while (D.def[0] == d0) CHECK(frame(20000) == 1);
    whole(0, 1);                                 /* (another view is another feed, of which nothing was said yet) */
    whole(1, 1);
    CHECK(D.def[1] != d1 && count(0) == 1 && count(1) == 1 && right(0, "one", "a.test.") && right(1, "two", "a.test.") && known(1, "a.test.")->serial == 77);
    /* a reload that does not end, and one whose zones cannot be made: nothing is whole, and that is said after a while, once */
    s = logged("ctrl.feed.incomplete");
    repl_pub_reload(true);
    zone_file("a2", "a.test.", 78, 4);
    reload_zone("two", "a.test.");
    CHECK(wait_log("'all' has had no complete set for 0 s: a reload is under way", 1) && wait_log("'new' has had", 1));
    quiet();
    CHECK(logged("ctrl.feed.incomplete") == s + 2);
    repl_pub_reload(false);
    w = D.whole[1];
    whole(1, w + 1);
    CHECK(known(1, "a.test.")->serial == 78 && logged("first complete set") == 5);
    /* no feed any more */
    conf(RC ZONES, DIRS);
    while (D.nfeeds) CHECK(frame(20000) == 1);
    quiet();
    conf(RC ZONES TWO, DIRS);
    whole(0, 1);
    whole(1, 1);
    CHECK(count(0) == 4 && right(0, "__default__", "a.test."));
}

/* What makes a feed another one, and what does not */
#define FOUR "zone \"a.test\" { type master; file \"%s/a\"; }; zone \"b.test\" { type master; file \"%s/b\"; }; zone \"c.test\" { type master; file \"%s/c\"; }; zone \"big.test\" { type master; file \"%s/big\"; };"
static uint64_t next_list(void) {                /* until the list of the reload has come; the definition of feed 0 */
    const unsigned n = D.lists;
    while (D.lists == n) CHECK(frame(20000) == 1);
    return D.def[0];
}
/* Until the thread has done everything that was there before this: it has taken the names of the zones that were published, and has then had nothing to do six times, with no frame between them.  No time
 * says that: on a busy host the thread gets no CPU for longer than any silence that one would wait for.  (conf() reads the files after the snapshot is there, so a first set can come before them) */
static void settled(void) {
    bool taken = false;
    unsigned from = atomic_load(&t_rests);
    for (const int64_t end = dns_mono_ms() + 120000; dns_mono_ms() < end;) {
        const int r = frame(taken && atomic_load(&t_rests) - from >= 6 ? 0 : REPL_NEWS_MS / 4);
        if (r < 0) return;
        if (r == 0 && taken && atomic_load(&t_rests) - from >= 6) return;
        if (r == 0 && taken) continue;
        pthread_mutex_lock(&M.mu);
        taken = M.len == 0;
        pthread_mutex_unlock(&M.mu);
        from = atomic_load(&t_rests);
    }
    CHECK(!"the thread has always something to do");
}
static void hold(bool on) {
    atomic_store(&t_hold, on);
    for (int i = 0; on && i < 12000 && !atomic_load(&t_held); i++) usleep(10000);
    CHECK(!on || atomic_load(&t_held));
}
/* It can speak all the time, or take a zone an octet at a time: the thread rests all the same, and lets the zone go */
static double cpu_s(clockid_t c) {
    struct timespec t;
    CHECK(clock_gettime(c, &t) == 0);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}
static double noise(unsigned ms) {               /* what the others take of a CPU while it says CANCEL again and again */
    static uint8_t b[4000];
    size_t n = 0, at = 0;
    while (n + 100 < sizeof(b)) n += ctl_kcr_put_cancel(b + n, 0);
    const double t0 = cpu_s(CLOCK_MONOTONIC), all = cpu_s(CLOCK_PROCESS_CPUTIME_ID), mine = cpu_s(CLOCK_THREAD_CPUTIME_ID);
    double is = 0;
    while (is == 0 || at) {                      /* (to the end of a frame) */
        const ssize_t k = write(D.out, b + at, n - at);
        if (k < 0) usleep(20);
        else at = (at + (size_t)k) % n;
        if (is == 0 && cpu_s(CLOCK_MONOTONIC) - t0 >= ms / 1e3) is = (cpu_s(CLOCK_PROCESS_CPUTIME_ID) - all - (cpu_s(CLOCK_THREAD_CPUTIME_ID) - mine)) / (cpu_s(CLOCK_MONOTONIC) - t0);
    }
    return is;
}
static double at_work(unsigned times) {          /* ... and while zones are wanted one after the other, with queries and so many times as long a rest */
    uint8_t id[KRS_ID_LEN];
    const unsigned was = g_times;
    atomic_store(&t_queries, times > 1);
    g_times = times;                             /* (the thread waits for a request) */
    const double t0 = cpu_s(CLOCK_MONOTONIC), all = cpu_s(CLOCK_PROCESS_CPUTIME_ID), mine = cpu_s(CLOCK_THREAD_CPUTIME_ID);
    for (int i = 0; i < 4; i++) {
        ask(0, "big.test.");
        CHECK(stream(id) == CTL_KCR_OK);
    }
    const double is = (cpu_s(CLOCK_PROCESS_CPUTIME_ID) - all - (cpu_s(CLOCK_THREAD_CPUTIME_ID) - mine)) / (cpu_s(CLOCK_MONOTONIC) - t0);
    usleep(100000);
    atomic_store(&t_queries, false);
    g_times = was;
    return is;
}
static void greedy(void) {
    static uint8_t b[16384];
    again();
    settled();
    const double one = at_work(1), eight = at_work(8);
    printf("    (%.0f %% of a CPU at work, %.0f %% while queries come)\n", one * 100, eight * 100);
    CHECK(one < 0.75 && eight < 0.25);
    again();
    settled();
    const double idle = noise(1500);
    usleep(500000);                              /* (all of it is read) */
    ask(0, "big.test.");
    while (D.f.type != CTL_KCR_DATA) CHECK(frame(20000) == 1);
    const double full = noise(500);              /* (the pipe is full, and a zone waits) */
    printf("    (%.0f %% of a CPU with nothing to do, %.0f %% with a full pipe)\n", idle * 100, full * 100);
    CHECK(idle < 0.75 && full < 0.75);
    for (int fast = 0; fast < 2; fast++) {       /* an octet now and then; and all of each frame in time, but a zone would take minutes */
        const unsigned n = logged("ctrl.link.broken");
        again();
        ask(0, "big.test.");
        CHECK(frame(20000) == 1);
        const int64_t t = dns_mono_ms();
        ssize_t k = 1;
        while (dns_mono_ms() - t < 9000 && (k > 0 || (k < 0 && errno == EAGAIN))) {
            k = read(D.in, b, fast ? sizeof(b) : 1);
            usleep(fast ? 60000 : 20000);
            if (!fast && dns_mono_ms() - t > 3000) while ((k = read(D.in, b, sizeof(b))) > 0) { }
        }
        CHECK(k == 0 && dns_mono_ms() - t < 9000 && logged("ctrl.link.broken") == n + 1 && unpinned("__default__", "big.test."));
    }
    CHECK(logged("has taken nothing of a zone for 30 s") == 1 && logged("takes less than 1 MiB of a zone in a second") == 1);
}

static void definitions(void) {
    conf(RC FOUR "publish-feed \"all\" { peers { r1; }; };", DIRS);
    const uint64_t d = next_list();
    whole(0, 1);
    settled();
    /* another peer: the same feed, nothing is said of the zones, and it is said to be whole once more, for the new one waits for that */
    unsigned s = D.said[0], w = D.whole[0];
    conf(RC FOUR "publish-feed \"all\" { peers { r1; r2; }; };", DIRS);
    CHECK(next_list() == d);
    whole(0, w + 1);
    CHECK(D.said[0] == s && D.peers[0] == 2);
    /* a reload that changes nothing of it: not even that */
    conf(RC FOUR "publish-feed \"all\" { peers { r1; r2; }; };", DIRS);
    CHECK(next_list() == d);
    quiet();
    /* a zone leaves the view: the same feed, and the zone is gone before it is whole */
    conf(RC "zone \"a.test\" { type master; file \"%s/a\"; }; publish-feed \"all\" { peers { r2; }; };", g_dir);
    CHECK(next_list() == d && D.whole[0] == w + 1);
    whole(0, w + 2);
    CHECK(count(0) == 1 && known(0, "a.test."));
    /* a list of zones, another list, and none again */
    conf(RC FOUR "publish-feed \"all\" { peers { r2; }; zones { \"b.test\"; }; };", DIRS);
    const uint64_t b = next_list();
    CHECK(b != d && count(0) == 0 && D.whole[0] == 0);
    whole(0, 1);
    CHECK(count(0) == 1 && known(0, "b.test."));
    conf(RC FOUR "publish-feed \"all\" { peers { r2; }; zones { \"b.test\"; \"c.test\"; }; };", DIRS);
    const uint64_t c = next_list();
    CHECK(c != b && c != d);
    conf(RC FOUR "publish-feed \"all\" { peers { r2; }; };", DIRS);
    CHECK(next_list() == d);
    whole(0, 1);
    /* the database of the view: another file, another driver, a file of the view's own, or none */
    static const char *const DB[] = { "driver sqlite3; database-file \"/one\";", "driver sqlite3; database-file \"/two\";", "driver postgresql; conninfo-file \"/one\";", "driver postgresql; conninfo-file \"/two\";",
                                      "driver postgresql; conninfo-file \"/two\"; schema \"x\";" };
    uint64_t seen[8];
    unsigned n = 0;
    server_config_t *k;
#define DEF_OF(...) do { k = conf_only(__VA_ARGS__); seen[n++] = feed_def(k, k->views, k->views->feeds); } while (0)
    for (unsigned i = 0; i < 5; i++)
        DEF_OF("options { database { %s loader-user \"l\"; }; remote-control { listen-on { 192.0.2.1; }; user \"p3\"; tx-user \"p4\"; }; }; view \"v\" { publish-feed \"f\" { peers { r1; }; }; };", DB[i]);
    DEF_OF("options { database { %s loader-user \"l\"; }; remote-control { listen-on { 192.0.2.1; }; user \"p3\"; tx-user \"p4\"; }; }; view \"v\" { database-file \"/v\"; publish-feed \"f\" { peers { r1; }; }; };", DB[0]);
    DEF_OF("options { database { %s loader-user \"l\"; }; remote-control { listen-on { 192.0.2.1; }; user \"p3\"; tx-user \"p4\"; }; }; view \"v\" { database none; publish-feed \"f\" { peers { r1; }; }; };", DB[0]);
    for (unsigned i = 0; i < n; i++) for (unsigned j = 0; j < i; j++) CHECK(seen[i] != seen[j]);
    DEF_OF("options { database { %s loader-user \"m\"; poll-interval 9; }; remote-control { listen-on { 192.0.2.1; }; user \"p3\"; tx-user \"p4\"; }; }; view \"v\" { publish-feed \"f\" { peers { r9; }; }; };", DB[0]);
    CHECK(seen[7] == seen[0]);                   /* (how the database is read is no part of it) */
#undef DEF_OF
    conf(RC ZONES TWO, DIRS);
    while (D.nfeeds != 2) CHECK(frame(20000) == 1);
    whole(0, 1);
    whole(1, 1);
}

/* The zone goes, by a reload, while it is being written: what was begun comes to its end (ASan: the entry and its version stay until then) */
static void removed(void) {
    uint8_t id[KRS_ID_LEN];
    ask(0, "big.test.");
    while (D.f.type != CTL_KCR_DATA) CHECK(frame(20000) == 1);
    uint8_t *const first = malloc(D.f.len);
    const size_t n = D.f.len;
    memcpy(first, D.f.data, n);
    for (int i = 0; i < 3; i++) {
        conf(RC "zone \"b.test\" { type master; file \"%s/b\"; };" TWO, g_dir);
        gc_snapshot_wait_idle();
        (void)zone_retire_process(true);
    }
    krs_reader_t *const r = krs_reader_new(false);
    krs_item_t it;
    krs_rc_t rc;
    krs_reader_feed(r, first, n);
    while ((rc = krs_reader_next(r, &it)) == KRS_OK) { }
    do {
        CHECK(rc == KRS_MORE && frame(20000) == 1);
        if (D.f.type != CTL_KCR_DATA) continue;
        krs_reader_feed(r, D.f.data, D.f.len);
        while ((rc = krs_reader_next(r, &it)) == KRS_OK) { }
    } while (D.f.type != CTL_KCR_END);
    CHECK(D.f.state == CTL_KCR_OK && krs_reader_finish(r, id) == KRS_OK && memcmp(id, D.f.id, sizeof(id)) == 0);
    krs_reader_free(r);
    free(first);
    while (known(0, "big.test.")) CHECK(frame(20000) == 1);
    conf(RC ZONES TWO, DIRS);
    while (count(0) != 4) CHECK(frame(20000) == 1);
    whole(0, D.whole[0] + 1);
    CHECK(count(0) == 4 && right(0, "__default__", "big.test."));
}

static void tags(void) {                         /* the tag definitions of the configuration are content of a zone that uses them */
    uint8_t id[KRS_ID_LEN];
    char p[300];
    snprintf(p, sizeof(p), "%s/t", g_dir);
    FILE *const f = fopen(p, "w");
    CHECK(f && fprintf(f, "$ORIGIN t.test.\n$TTL 60\n@ SOA ns1 h 1 2 3 4 5\n@ NS ns1\nns1 A 192.0.2.1\n$ECS-SUBNET lan\nwww A 192.0.2.2\n") > 0);
    fclose(f);
#define TAGGED(net) RC "options { ecs-tags { tag \"lan\" { " net "; }; }; };\nzone \"t.test\" { type master; file \"%s/t\"; }; zone \"b.test\" { type master; file \"%s/b\"; }; publish-feed \"all\" { peers { r1; }; };"
    conf(TAGGED("192.0.2.0/24"), g_dir, g_dir);
    unsigned w = D.whole[0];
    whole(0, w + 1);
    CHECK(count(0) == 2 && right(0, "__default__", "t.test.") && right(0, "__default__", "b.test."));
    memcpy(id, known(0, "t.test.")->id, sizeof(id));
    w = D.whole[0];
    conf(TAGGED("198.51.100.0/24"), g_dir, g_dir);
    whole(0, w + 1);
    CHECK(right(0, "__default__", "t.test.") && memcmp(id, known(0, "t.test.")->id, sizeof(id)) != 0);
}

#define DB "options { %s database { driver sqlite3; database-file \"/x\"; loader-user \"l\"; }; remote-control { listen-on { 192.0.2.1; }; user \"p3\"; tx-user \"p4\"; }; };\n" \
           "view \"src\" { match-clients { 192.0.2.1; }; database none; zone \"a.test\" { type master; file \"%s/a\"; }; zone \"c.test\" { type master; file \"%s/c\"; }; zone \"big.test\" { type master; file \"%s/big\"; }; };\n" \
           "view \"db\" { %s zone \"b.test\" { type master; file \"%s/b\"; }; zone \"h.test\" { type forward; forwarders { 192.0.2.3; }; };\n" \
           "publish-feed \"d\" { peers { r1; }; }; publish-feed \"l\" { peers { r1; }; zones { %s }; }; };\n"
#define DB_ARGS(o, v) o, g_dir, g_dir, g_dir, v, g_dir, *(v) ? "\"b.test\";" : "\"a.test\"; \"n.test\";"

/* Zones of a database: they come by walks, and a set is whole only when nothing has changed from the first zone to the last */
static void database(void) {
    uint8_t id[KRS_ID_LEN], is[KRS_ID_LEN];
    unsigned w, l;
    b_set("a.test.", true, 11);
    b_set("n.test.", false, 0);
    b_set("h.test.", true, 13);                  /* (hidden by the zone of the configuration) */
    B.why = "the list is not whole";
    conf(DB, DB_ARGS("", ""));
    while (strcmp(D.feed[0], "d") != 0) CHECK(frame(20000) == 1);
    CHECK(wait_log("'d' has had no complete set for 0 s: the list is not whole", 1) && wait_log("'l' has had no complete set for 0 s: the list is not whole", 1));
    CHECK(D.whole[0] == 0 && logged("no complete set for 0 s: the list is not whole") == 2);
    /* the list is there, and the data of a zone is not: that is waited for, and then the zone is unavailable */
    b_batch(NULL);
    int64_t t = dns_mono_ms();
    whole(0, 1);
    whole(1, 1);
    CHECK(dns_mono_ms() - t >= REPL_LATE_MS && logged("'d' has its first complete set: 4 zones, 2 of them unavailable") == 1);
    CHECK(count(0) == 4 && right_db(0, "a.test.") && right(0, "db", "b.test.") && !known(0, "h.test.")->there && !known(0, "n.test.")->there && count(1) == 2 && right_db(1, "a.test."));
    ask(0, "a.test.");
    CHECK(stream(id) == CTL_KCR_OK && want_of("db", "src", "a.test.", is) && memcmp(id, is, sizeof(id)) == 0);
    ask(0, "n.test.");
    CHECK(stream(id) == CTL_KCR_NOT_THERE);
    quiet();
    /* its settings change, and are taken back before the data comes: no version had both, and nothing is said */
    w = D.said[0] + D.said[1];
    atomic_store(&b_odd, true);
    job_published("db", "a.test.");
    settled();
    CHECK(!atomic_load(&b_odd) && D.said[0] + D.said[1] == w && right_db(0, "a.test.") && right_db(1, "a.test."));
    /* (of a view without feeds no version is kept) */
    replaced(entry_of("src", "c.test."), atomic_load(&entry_of("src", "c.test.")->rcu.active));
    pthread_mutex_lock(&K.mu);
    CHECK(K.n == 0);
    pthread_mutex_unlock(&K.mu);
    w = 0;
    /* data comes without a batch; another version of it; a batch with nothing in it for this view */
    b_set("c.test.", false, 0);
    job_published("db", "c.test.");                  /* a name that is new: a walk finds it */
    whole(0, 2);
    CHECK(count(0) == 5 && !known(0, "c.test.")->there);
    B.later = 2;
    b_set("c.test.", true, 17);
    job_published("db", "c.test.");
    whole(0, 3);
    CHECK(right_db(0, "c.test.") && B.later == 0);
    job_published("db", "other.test.");              /* a secondary: the database has no primary zone of this name */
    b_batch(NULL);
    quiet();
    /* data that cannot be used */
    B.bad = 1;
    b_set("c.test.", true, 19);
    job_published("db", "c.test.");
    whole(0, 4);
    CHECK(!known(0, "c.test.")->there && B.bad == 0);
    job_published("db", "c.test.");
    whole(0, 5);
    CHECK(right_db(0, "c.test."));
    /* data that cannot be read now, and karidns-ctrl wants it: that has failed, the zone is not gone, and nothing else waits for it */
    B.later = 1000000;
    ask(0, "c.test.");
    CHECK(stream(id) == CTL_KCR_FAILED && right_db(0, "c.test."));
    ask(0, "b.test.");
    CHECK(stream(id) == CTL_KCR_OK);
    B.later = 0;
    ask(0, "c.test.");
    CHECK(stream(id) == CTL_KCR_OK && memcmp(id, known(0, "c.test.")->id, sizeof(id)) == 0);
    /* zones come and go with a batch, and nothing is whole while it is under way */
    l = D.whole[0];
    b_batch("a batch is under way");
    b_del("a.test.");
    b_set("big.test.", true, 23);
    job_published("db", "big.test.");
    CHECK(wait_log("'d' has had no complete set for 0 s: a batch is under way", 1) && D.whole[0] == l);
    b_batch(NULL);
    whole(0, l + 1);
    whole(1, D.whole[1] + 1);
    CHECK(!known(0, "a.test.") && !known(1, "a.test.") && right_db(0, "big.test.") && wait_log("'d' has a complete set again: 5 zones, 2 of them", 1) && logged("'l' has a complete set again: 1 zone,") == 1);
    /* another batch in the middle of a walk: it is done again */
    l = D.whole[0];
    pthread_mutex_lock(&B.mu);
    const int walks = B.walks;
    pthread_mutex_unlock(&B.mu);
    b_set("a.test.", true, 11);
    B.change = 1;
    b_batch(NULL);
    whole(0, l + 1);
    CHECK(right_db(0, "a.test.") && B.walks >= walks + 2);
    /* a record that cannot be read: what the walk did not see is not gone */
    while (frame(5 * REPL_NEWS_MS) == 1) { }     /* (the other feed) */
    l = D.whole[0];
    w = D.said[0];
    b_del("a.test.");
    B.broken = 1;
    b_batch(NULL);
    CHECK(wait_log("a record of the zone store cannot be read", 2));
    quiet();
    CHECK(D.whole[0] == l && D.said[0] == w && known(0, "a.test."));
    B.broken = 0;
    whole(0, l + 1);
    CHECK(!known(0, "a.test."));
    /* a zone that is there again 255 walks after the last one that has seen it (that was once the same number) */
    l = D.whole[0];
    b_set("a.test.", true, 11);
    b_batch(NULL);
    whole(0, l + 1);
    settled();
    const int seen_at = B.walks;
    b_del("a.test.");
    while (B.walks < seen_at + 254) {
        const int before = B.walks;
        b_batch(NULL);
        for (int i = 0; i < 20000 && B.walks == before; i++) usleep(1000);
        CHECK(B.walks > before);
        usleep(3000);                                /* (it has ended: another batch in the middle would make two of it) */
    }
    settled();
    CHECK(B.walks == seen_at + 254 && !known(0, "a.test."));
    l = D.whole[0];
    b_set("a.test.", true, 11);
    b_batch(NULL);
    whole(0, l + 1);
    CHECK(right_db(0, "a.test."));
    l = D.whole[0];
    b_del("a.test.");
    b_batch(NULL);
    whole(0, l + 1);
    CHECK(!known(0, "a.test."));
    /* a snapshot that was built again (a member of a catalog came or went) */
    while (frame(5 * REPL_NEWS_MS) == 1) { }
    l = D.whole[0] + D.whole[1];
    w = D.said[0] + D.said[1];
    atomic_fetch_add(&g_zone_db_rebuild_gen, 1);
    settled();                                       /* (a feed names a zone that is nowhere: that can be a member, so the names are read again) */
    CHECK(D.whole[0] + D.whole[1] == l && D.said[0] + D.said[1] == w);
    /* many zones; and fewer: the table makes room */
    for (int k = 0; k < 2; k++) {
        l = D.whole[0];
        for (int i = 0; i < 3000; i++) {
            char n[24];
            snprintf(n, sizeof(n), "%d-%d.test.", k, i);
            b_set(n, false, 0);
        }
        b_batch(NULL);
        whole(0, l + 1);
        CHECK(count(0) == 3005 && known(0, k ? "1-2999.test." : "0-2999.test.") && right_db(0, "big.test."));
        l = D.whole[0];
        pthread_mutex_lock(&B.mu);
        int n = 0;
        for (int i = 0; i < B.n; i++) if (B.z[i].name[0] > '1') B.z[n++] = B.z[i];
        B.n = n;
        pthread_mutex_unlock(&B.mu);
        b_batch(NULL);
        whole(0, l + 1);
        CHECK(count(0) == 5);
    }
    /* a setting for all zones; the view takes no zones from the database any more; and again */
    l = D.whole[0];
    conf(DB, DB_ARGS("additional-from-auth no;", ""));
    whole(0, l + 1);
    CHECK(right_db(0, "big.test.") && right_db(0, "c.test.") && right(0, "db", "b.test."));
    const uint64_t d = D.def[0];
    conf(DB, DB_ARGS("", "database none;"));
    while (D.def[0] == d) CHECK(frame(20000) == 1);
    whole(0, 1);                                 /* (each time it is another feed) */
    CHECK(count(0) == 1 && right(0, "db", "b.test."));
    conf(DB, DB_ARGS("", ""));
    while (D.def[0] != d) CHECK(frame(20000) == 1);
    whole(0, 1);
    CHECK(count(0) == 5 && right_db(0, "c.test."));
    /* a new karidns-ctrl hears of all of them */
    drop();
    hands();
    send_out(ctl_kcr_put_hello, NULL, 0);
    whole(0, 1);
    CHECK(count(0) == 5 && right_db(0, "big.test.") && right_db(0, "c.test."));
    /* no memory in a walk */
    for (int i = 1; i < 6; i++) {
        char n[24];
        l = D.whole[0];
        for (int k = 0; k < 80; k++) {
            snprintf(n, sizeof(n), "%d-%d.test.", i, k);
            b_set(n, false, 0);
        }
        atomic_store(&t_no_memory, i * 20);
        b_batch(NULL);
        whole(0, l + 1);
        atomic_store(&t_no_memory, 0);
        CHECK(count(0) == 5 + 80 * (unsigned)i);
    }
    /* a new feed: zones whose data was refused are not waited for */
    pthread_mutex_lock(&B.mu);
    B.n = 0;
    pthread_mutex_unlock(&B.mu);
    b_set("a.test.", true, 11);
    b_set("n.test.", false, DBREG_FEED_NEVER);
    atomic_store(&t_late, 3600000);
    b_batch(NULL);
    conf(DB, "", g_dir, g_dir, g_dir, "", g_dir, "\"a.test\"; }; }; publish-feed \"fresh\" { peers { r1; }; zones { \"a.test\"; \"n.test\";");
    while (D.nfeeds != 3) CHECK(frame(20000) == 1);
    whole(2, 1);
    CHECK(count(2) == 2 && right_db(2, "a.test.") && !known(2, "n.test.")->there);
    atomic_store(&t_late, 400);
}

/* ---- secondary zones ---- */

static void sec_file(const char *file, const char *zone, unsigned serial, const char *more) {
    char p[300];
    snprintf(p, sizeof(p), "%s/%s", g_dir, file);
    FILE *const f = fopen(p, "w");
    CHECK(f && fprintf(f, "$ORIGIN %s\n$TTL 300\n@ SOA ns1 h %u 3600 600 86400 60\n@ NS ns1\nns1 A 192.0.2.1\n%s", zone, serial, more) > 0);
    fclose(f);
}
/* a transfer brings a version (a member has no zone { }) ... */
static void arrives(const char *view, const char *zone, const char *file, unsigned serial, const char *more) {
    char p[300], *type = "slave";
    sec_file(file, zone, serial, more);
    snprintf(p, sizeof(p), "%s/%s", g_dir, file);
    zone_config_t z = { .domain = (char *)(uintptr_t)zone, .type = type, .file = p };
    zone_config_t *const own = find_zone_config_in_view(acquire_config_snapshot(), view, zone);
    CHECK(reload_master_zone(entry_of(view, zone), own && own->file ? own : &z) == RELOAD_OK);
}
/* ... and then the members of a catalog zone are made */
static void members(const char *view, const char *zone) { catalog_process_membership(entry_of(view, zone), find_zone_config_in_view(acquire_config_snapshot(), view, zone), view); }
#define V2 "version TXT \"2\"\n"
#define SLAVE(n, more) "zone \"" n ".test\" { type slave; masters { 192.0.2.9; }; file \"%s/" n "\"; " more "};\n"
#define SECS(c2) RC "zone \"p.test\" { type master; file \"%s/p\"; }; zone \"e.test\" { type slave; masters { 192.0.2.9; }; };\n" SLAVE("q", "") SLAVE("c1", "catalog-zone yes; ") SLAVE("c2", c2) \
    "publish-feed \"with\" { peers { r1; }; secondaries yes; }; publish-feed \"plain\" { peers { r1; }; }; publish-feed \"named\" { peers { r1; }; zones { \"p.test\"; \"m1.test\"; }; };\n"
#define SECS_ARGS g_dir, g_dir, g_dir, g_dir
static void secondaries(void) {
    uint8_t id[KRS_ID_LEN];
    const char *const V = "__default__";
    unsigned w[3];
#define NOTE() do { settled(); for (int i_ = 0; i_ < 3; i_++) w[i_] = D.whole[i_]; } while (0)
    zone_file("p", "p.test.", 1, 2);
    sec_file("q", "q.test.", 1, "www A 192.0.2.2\n");
    sec_file("c2", "c2.test.", 1, V2 "b.zones PTR m2.test.\n");
    B.tried = false;
    conf(SECS("catalog-zone yes; "), SECS_ARGS);
    while (strcmp(D.feed[0], "with") != 0) CHECK(frame(20000) == 1);
    memset(D.gone, 0, sizeof(D.gone));
    /* a catalog zone that nobody has sent yet, and one that cannot be used from the start on, have members, and nobody knows them.  A feed without secondary zones does not mind */
    whole(1, 1);
    CHECK(count(1) == 1 && right(1, V, "p.test."));
    CHECK(wait_log("'with' has had no complete set for 0 s: the stored copies of the secondary zones are still being read", 1));
    B.tried = true;
    CHECK(wait_log("'with' has had no complete set for 0 s: the catalog zone 'c1.test.' has not been received yet", 1));
    CHECK(wait_log("'named' has had no complete set for 0 s: the catalog zone 'c1.test.' has not been received yet", 1));
    arrives(V, "c1.test.", "c1", 1, "a.zones PTR m1.test.\n");
    members(V, "c1.test.");
    CHECK(wait_log("'with' has had no complete set for 0 s: the members of the catalog zone 'c1.test.' are not made, or it cannot be used", 1));
    settled();
    CHECK(D.whole[0] == 0 && D.whole[2] == 0);
    /* a good version; then the members.  Zones without data are unavailable, and not waited for */
    arrives(V, "c1.test.", "c1", 2, V2 "a.zones PTR M1.test.\n");
    settled();
    CHECK(D.whole[0] == 0 && D.whole[2] == 0);
    members(V, "c1.test.");
    whole(0, 1);
    whole(2, 1);
    CHECK(count(0) == 7 && right(0, V, "p.test.") && right(0, V, "q.test.") && right(0, V, "c1.test.") && right(0, V, "c2.test.") && !known(0, "e.test.")->there && !known(0, "m1.test.")->there && !known(0, "m2.test.")->there);
    CHECK(count(2) == 2 && right(2, V, "p.test.") && !known(2, "m1.test.")->there && count(1) == 1);
    arrives(V, "m1.test.", "m1", 5, "www A 192.0.2.3\n");
    whole(0, 2);
    whole(2, 2);
    CHECK(right(0, V, "m1.test.") && right(2, V, "m1.test.") && known(0, "m1.test.")->serial == 5);
    ask(0, "m1.test.");
    CHECK(stream(id) == CTL_KCR_OK && memcmp(id, known(0, "m1.test.")->id, sizeof(id)) == 0);
    ask(1, "m1.test.");
    CHECK(stream(id) == CTL_KCR_NOT_THERE);
    /* a new version of a catalog zone whose members are not made yet: no set, whatever else changes.  It is broken: the members stay, and the feed goes on */
    NOTE();
    arrives(V, "c1.test.", "c1", 3, "a.zones PTR m1.test.\n");
    arrives(V, "q.test.", "q", 2, "www A 192.0.2.4\n");
    settled();
    CHECK(D.whole[0] == w[0] && known(0, "q.test.")->serial == 2);
    members(V, "c1.test.");
    whole(0, w[0] + 1);
    CHECK(count(0) == 7 && right(0, V, "m1.test.") && D.gone[0] == 0);
    /* the control thread is to look again (the name of a member is free) */
    NOTE();
    atomic_store(&g_catalog_recheck, true);
    arrives(V, "q.test.", "q", 3, "");
    settled();
    CHECK(D.whole[0] == w[0]);
    catalog_recheck_tick();
    whole(0, w[0] + 1);
    CHECK(!catalog_recheck_pending() && count(0) == 7 && right(0, V, "q.test."));
    /* a member goes from one catalog zone to the other (RFC 9432 section 4.3.1): it never leaves the feed */
    arrives(V, "c1.test.", "c1", 4, V2 "a.zones PTR m1.test.\ncoo.a.zones PTR c2.test.\n");
    members(V, "c1.test.");
    arrives(V, "c2.test.", "c2", 2, V2 "b.zones PTR m2.test.\na.zones PTR m1.test.\n");
    members(V, "c2.test.");
    arrives(V, "c1.test.", "c1", 5, V2);
    members(V, "c1.test.");
    settled();
    CHECK(D.gone[0] == 0 && D.gone[2] == 0 && count(0) == 7 && right(0, V, "m1.test.") && strcmp(zone_entry_catalog_owner(entry_of(V, "m1.test.")), "c2.test.") == 0);
    /* a catalog zone that is none for a while: its members go here, and so they do in the feed; as one again it is read anew, before any set is whole */
    NOTE();
    conf(SECS(""), SECS_ARGS);
    whole(0, w[0] + 1);
    CHECK(count(0) == 5 && D.gone[0] == 2 && !known(0, "m1.test.") && !known(0, "m2.test.") && atomic_load(&zone_x(entry_of(V, "c2.test."))->catalog_made) == 0);
    NOTE();
    conf(SECS("catalog-zone yes; "), SECS_ARGS);
    whole(0, w[0] + 1);
    CHECK(count(0) == 7 && D.gone[0] == 2);
    /* a member that the catalog zone does not list any more goes */
    settled();
    arrives(V, "c2.test.", "c2", 3, V2 "a.zones PTR m1.test.\n");
    members(V, "c2.test.");
    settled();
    CHECK(count(0) == 6 && D.gone[0] == 3 && !known(0, "m2.test.") && known(0, "m1.test."));
    /* a zone expires, and a refresh finds it as it was: nobody publishes anything */
    NOTE();
    zone_db_entry_t *const s = entry_of(V, "q.test.");
    acquire_config_snapshot()->serve_stale = false;
    atomic_store(&s->expire_at, time(NULL) - 5);
    whole(0, w[0] + 1);
    CHECK(!known(0, "q.test.")->there && count(0) == 6);
    ask(0, "q.test.");
    CHECK(stream(id) == CTL_KCR_NOT_THERE);
    atomic_store(&s->expire_at, time(NULL) + 3600);
    whole(0, w[0] + 2);
    CHECK(right(0, V, "q.test."));
    /* every allocation fails once */
    for (int i = 1; i < 60; i++) {
        settled();
        const unsigned n = D.whole[0], gone = D.gone[0];
        sec_file("q", "q.test.", 10 + (unsigned)i, "");
        atomic_store(&t_no_memory, i);
        conf(SECS("catalog-zone yes; "), SECS_ARGS);
        arrives(V, "q.test.", "q", 10 + (unsigned)i, "");
        whole(0, n + 1);
        atomic_store(&t_no_memory, 0);
        settled();
        CHECK(D.gone[0] == gone && count(0) == 6 && known(0, "q.test.")->serial == 10 + (unsigned)i && right(0, V, "c2.test."));
    }
#undef NOTE
}

/* How old the zones are (docs/kdctl1-spec.md 13.5, "The age"): after secondaries() */
static repl_status_t *status_is(const char *feed, repl_status_state_t state, const char *why);
static void ages_never(void) {                   /* a moment that nobody knows is no number */
    pub_zone_t z = { .old = true, .when = CTL_WHEN_NEVER, .old_said = 1 };
    age_note(&z, true, CTL_WHEN_NEVER);
    CHECK(z.old_said == 1);
    age_note(&z, true, 5000);
    CHECK(z.old_said == 0 && z.when == 5000);
    z.old_said = 1;
    age_note(&z, true, 5999);
    CHECK(z.old_said == 1 && z.when == 5000);
    age_note(&z, true, CTL_WHEN_NEVER);
    CHECK(z.old_said == 0 && z.when == CTL_WHEN_NEVER);
}
static bool says_age(const char *zone, bool old, uint32_t age) {      /* until karidns-ctrl hears that, up to 2 s more or less */
    for (const int64_t end = dns_mono_ms() + 10000; dns_mono_ms() < end; (void)frame(REPL_NEWS_MS)) {
        const known_t *const k = known(0, zone);
        if (k && k->old == old && (!old || ((int64_t)k->age + 2 >= age && k->age <= (int64_t)age + 2))) return true;
    }
    const known_t *const k = known(0, zone);
    printf("%s: old %d, age %u\n", zone, k ? k->old : -1, k ? k->age : 0);
    return false;
}
/* its last refresh was so long ago, and said that the server where the zone begins had not been heard of for so many seconds */
static void refreshed(zone_db_entry_t *e, int64_t ago_ms, unsigned gone) {
    zone_x_t *const x = zone_x_need(e);
    const int64_t at = dns_mono_ms() - ago_ms;
    atomic_store(&x->xfr_confirmed, at - (int64_t)gone * 1000);
    atomic_store(&x->xfr_ok_ms, at);
}
static zone_ext_shared_t *settings_of(const char *text) {
    static char canon[KARIDNS_SETTINGS_MAX + 1];
    char err[200];
    const size_t n = zone_settings_canonical(text, strlen(text), NULL, 0, canon, sizeof(canon), err, sizeof(err));
    zone_ext_shared_t *const sh = n == (size_t)-1 ? NULL : zone_rx_settings_parse_ex(canon, n, err, sizeof(err));
    CHECK(sh);
    return sh;
}
static void ages(void) {
    const char *const V = "__default__";
    conf(SECS("catalog-zone yes; "), SECS_ARGS);
    settled();
    zone_db_entry_t *const e = entry_of(V, "q.test.");
    zone_x_t *const x = zone_x_need(e);
    const uint32_t refresh = atomic_load(&e->refresh);
    CHECK(refresh && atomic_load(&e->expire) == 86400);
    /* none of its zones begins here but one: as old as the last look at them, again and again.  A feed with primary zones alone says nothing, which means 0 */
    const unsigned n = D.aged[0];
    settled();
    CHECK(D.age[0] == 1 && D.aged[0] > n && D.aged[1] == 0 && D.olds[1] == 0);
    /* since the start nobody has heard of the primary: the time of the stored copy or of the file */
    atomic_store(&x->xfr_ok_ms, 0);
    atomic_store(&e->expire_at, 0);
    atomic_store(&e->last_successful_transfer, 0);
    CHECK(says_age("q.test.", true, CTL_AGE_MAX));      /* (nobody has ever confirmed it: that is no number, and it is not young) */
    atomic_store(&e->last_successful_transfer, time(NULL) - 500);
    CHECK(says_age("q.test.", true, 500));
    atomic_store(&e->expire_at, atomic_load(&e->last_successful_transfer) + 86400 - 100);      /* (and its primary had not heard of its own one then) */
    CHECK(says_age("q.test.", true, 600));
    /* a zone that is handed over says how old it is by itself: a peer can have it before a list that says so (a primary zone: 0; one that nobody has ever confirmed: not known) */
    uint8_t id[KRS_ID_LEN];
    ask(0, "q.test.");
    CHECK(stream(id) == CTL_KCR_OK && g_age >= 600 && g_age <= 610);
    refreshed(e, 0, 3600);
    ask(0, "q.test.");
    CHECK(stream(id) == CTL_KCR_OK && g_age >= 3600 && g_age <= 3610);
    refreshed(e, 0, 0);
    ask(0, "q.test.");
    CHECK(stream(id) == CTL_KCR_OK && g_age >= 1 && g_age <= 10);
    refreshed(e, 500000, 0);                     /* (a refresh that succeeded and is not due again: the zone counts as young in the feed, plan section 5, but the version says what is known) */
    ask(0, "q.test.");
    CHECK(stream(id) == CTL_KCR_OK && g_age >= 500 && g_age <= 510);
    ask(0, "p.test.");
    CHECK(stream(id) == CTL_KCR_OK && g_age == 0);
    atomic_store(&x->xfr_ok_ms, 0);
    atomic_store(&e->expire_at, 0);
    atomic_store(&e->last_successful_transfer, 0);
    ask(0, "q.test.");
    CHECK(stream(id) == CTL_KCR_OK && g_age == CTL_AGE_NONE);
    /* the clock is a month ahead: with a refresh since the start nothing counts but the monotonic one */
    refreshed(entry_of(V, "c1.test."), 0, 0);
    refreshed(entry_of(V, "c2.test."), 0, 0);
    refreshed(e, 0, 0);
    CHECK(says_age("q.test.", false, 0));
    settled();
    const unsigned o = D.olds[0];
    atomic_store(&t_wall, 30 * 86400);
    settled();
    CHECK(D.olds[0] == o && !known(0, "q.test.")->old);
    atomic_store(&t_wall, 0);
    /* the primary is a secondary itself, and has not heard of its own one for 100 s, whatever the refresh says; what it says is not repeated */
    refreshed(e, 0, 100);
    CHECK(says_age("q.test.", true, 100));
    settled();
    const unsigned m = D.olds[0];
    settled();
    CHECK(D.olds[0] == m);
    /* a new version: its age stands behind it, and in front of COMPLETE (take() looks) */
    const unsigned w = D.whole[0];
    refreshed(e, 0, 300);
    arrives(V, "q.test.", "q", 1000, "");
    whole(0, w + 1);
    CHECK(known(0, "q.test.")->serial == 1000 && says_age("q.test.", true, 300));
    /* another version is being installed: its settings and its times are there before its data.  It is refused, and they are taken back: nobody has heard of either */
    settled();
    const unsigned s = D.said[0], s2 = D.olds[0];
    pthread_mutex_lock(&e->writer_lock);
    CHECK(!zone_rx_settings_apply_locked(e, settings_of("allow-transfer { 192.0.2.77; };\n")));
    refreshed(e, 0, 7000);
    published(V, "q.test.");
    settled();
    settled();
    const unsigned s3 = D.said[0], s4 = D.olds[0];
    refreshed(e, 0, 300);
    zone_ext_shared_unref(zone_rx_settings_apply_locked(e, NULL));
    pthread_mutex_unlock(&e->writer_lock);
    CHECK(s3 == s && s4 == s2);
    settled();
    CHECK(D.said[0] == s && known(0, "q.test.")->old && known(0, "q.test.")->age < 400);
    /* in a circle of secondaries each one says a second less than all of it */
    refreshed(e, 0, 1);
    CHECK(says_age("q.test.", true, 1));
    /* it cannot be looked at (a version is being installed, and that takes long): the feed is as old as the last look at it.  After a while it is an exception, and the others go on; and that ends too */
    refreshed(e, 0, 0);
    CHECK(says_age("q.test.", false, 0));
    settled();
    pthread_mutex_lock(&e->writer_lock);
    atomic_store(&t_unseen, 3000);
    const unsigned s5 = D.olds[0];
    for (int64_t end = dns_mono_ms() + 10000; dns_mono_ms() - D.when[0] < 2500 && dns_mono_ms() < end;) (void)frame(REPL_NEWS_MS);
    CHECK(dns_mono_ms() - D.when[0] >= 2500 && D.olds[0] == s5);      /* (nothing is said: the time runs here) */
    CHECK(says_age("q.test.", true, 3));
    settled();
    const int64_t age2 = dns_mono_ms() - D.when[0];
    pthread_mutex_unlock(&e->writer_lock);
    CHECK(age2 <= 2000 && says_age("q.test.", false, 0));
    atomic_store(&t_unseen, 30000);
    /* several of them: every one is said before the younger age.  (Nobody looks at them before all have their times) */
    static const char *const THREE[] = { "c1.test.", "c2.test.", "q.test.", NULL };
    for (int i = 0; i < 3; i++) pthread_mutex_lock(&entry_of(V, THREE[i])->writer_lock);
    settled();                                   /* (the last look at them is said) */
    for (int i = 0; i < 3; i++) refreshed(entry_of(V, THREE[i]), 0, 90 + (unsigned)i * 10);
    g_first = THREE;
    for (int i = 0; i < 3; i++) pthread_mutex_unlock(&entry_of(V, THREE[i])->writer_lock);
    CHECK(says_age("c1.test.", true, 90) && says_age("c2.test.", true, 100) && says_age("q.test.", true, 110));
    const unsigned n3 = D.aged[0];
    for (int i = 0; i < 500 && D.aged[0] == n3; i++) (void)frame(REPL_NEWS_MS);
    CHECK(D.aged[0] > n3);
    g_first = NULL;
    for (int i = 0; i < 3; i++) refreshed(entry_of(V, THREE[i]), 0, 0);
    CHECK(says_age("c1.test.", false, 0) && says_age("c2.test.", false, 0));
    /* the last refresh has failed; it comes back */
    refreshed(e, 0, 0);
    CHECK(says_age("q.test.", false, 0));
    refreshed(e, 40000, 0);
    atomic_store(&x->xfr_failed, true);
    CHECK(says_age("q.test.", true, 40));
    atomic_store(&x->xfr_failed, false);
    CHECK(says_age("q.test.", false, 0));
    /* no refresh, and nobody says why */
    refreshed(e, (int64_t)refresh * 1000 + 50000, 0);
    settled();
    CHECK(!known(0, "q.test.")->old);
    refreshed(e, (int64_t)refresh * 1000 + 61000, 0);
    CHECK(says_age("q.test.", true, refresh + 61));
    /* one that expires is not there, so it has no age; and a new karidns-ctrl hears of all ages again */
    acquire_config_snapshot()->serve_stale = false;
    atomic_store(&e->expire_at, time(NULL) - 5);
    for (int i = 0; i < 500 && known(0, "q.test.")->there; i++) (void)frame(REPL_NEWS_MS);
    CHECK(!known(0, "q.test.")->there && !known(0, "q.test.")->old);
    atomic_store(&e->expire_at, 0);
    CHECK(says_age("q.test.", true, refresh + 61));
    drop();
    hands();
    send_out(ctl_kcr_put_hello, NULL, 0);
    whole(0, 1);
    CHECK(D.age[0] == 1 && known(0, "q.test.")->old && known(0, "q.test.")->age + 5 >= refresh + 61);
    settled();
    /* it is a primary zone now: that it is old is taken back, and so is the age of the feed when it has no secondary zone any more */
#define ONE(type) "zone \"q.test\" { type " type "; file \"%s/q\"; }; publish-feed \"with\" { peers { r1; }; secondaries yes; };\n"
    conf(RC ONE("slave; masters { 192.0.2.9; }"), g_dir);
    settled();
    refreshed(entry_of(V, "q.test."), 0, 200);
    CHECK(says_age("q.test.", true, 200) && D.age[0] == 1);
    (void)status_is("with", REPL_ST_STALE, "nobody has confirmed q.test. for 20");
    conf(RC ONE("master"), g_dir);
    CHECK(says_age("q.test.", false, 0));
    settled();
    CHECK(right(0, V, "q.test.") && D.age[0] == 0);
}

/* ---- differences (docs/krs1-spec.md 7) ---- */

static buf_t g_before;
/* the difference in g_stream leads from the zone in g_before to the version with this id */
static bool leads_to(const uint8_t want[KRS_ID_LEN]) {
    krs_reader_t *const a = krs_reader_new(false), *const d = krs_reader_new(true);
    krs_writer_t *const w = krs_writer_new(false, NULL, NULL);
    krs_reader_feed(a, g_before.p, g_before.n);
    krs_reader_feed(d, g_stream.p, g_stream.n);
    krs_src_t sa = krs_reader_src(a), sd = krs_reader_src(d);
    uint8_t id[KRS_ID_LEN];
    const char *why = "";
    const krs_rc_t rc = krs_diff_apply(&sa, &sd, w, id, &why);
    if (rc != KRS_OK) printf("the difference: %s\n", why);
    krs_writer_free(w);
    krs_reader_free(a);
    krs_reader_free(d);
    return rc == KRS_OK && memcmp(id, want, KRS_ID_LEN) == 0;
}
static void take_before(unsigned feed, const char *zone, uint8_t id[KRS_ID_LEN]) {
    ask(feed, zone);
    CHECK(stream(id) == CTL_KCR_OK && g_kind == CTL_KCR_WHOLE);
    g_before.n = 0;
    (void)buf_sink(&g_before, g_stream.p, g_stream.n);
}
static bool none_kept(void) {
    for (int i = 0; i < 500; i++, usleep(10000)) {
        pthread_mutex_lock(&K.mu);
        const size_t n = K.n, b = K.bytes;
        pthread_mutex_unlock(&K.mu);
        if (n == 0) return b == 0 && !K.head && !K.tail;
    }
    return false;
}
/* versions are let go in any order */
static void kept_order(void) {
    zone_db_entry_t *e[7];
    keep_t *k[7];
    char z[24];
    CHECK(none_kept());
    for (int i = 0; i < 7; i++) {
        snprintf(z, sizeof(z), "e%d.test.", i);
        e[i] = entry_of("__default__", z);
    }
    for (int i = 0; i < 7; i++) replaced(e[i], atomic_load(&e[i]->rcu.active));
    static const int order[] = { 3, 0, 6, 5, 1, 4, 2 };
    for (int n = 0; n < 7; n++) {
        CHECK((k[n] = keep_take(e[order[n]], 0)) != NULL && k[n]->e == e[order[n]]);
        pthread_mutex_lock(&K.mu);
        size_t f = 0, b = 0;
        for (const keep_t *p = K.head; p; p = p->next) f++;
        for (const keep_t *p = K.tail; p; p = p->prev) b++;
        CHECK(f == K.n && b == K.n && K.n == (size_t)(6 - n));
        pthread_mutex_unlock(&K.mu);
    }
    for (int n = 0; n < 7; n++) keep_drop(k[n]);
    CHECK(none_kept());
}
#define DIFFS(more) RC "zone \"d.test\" { type master; file \"%s/d\"; " more " }; zone \"p.test\" { type master; file \"%s/p\"; }; publish-feed \"with\" { peers { r1; }; }; publish-feed \"named\" { peers { r1; }; zones { \"d.test\"; }; };\n"
static char g_lines[30000];
static void d_file(unsigned serial, unsigned changed) {      /* 200 records, one of them another one each time */
    size_t n = 0;
    for (unsigned i = 0; i < 200; i++) n += (size_t)snprintf(g_lines + n, sizeof(g_lines) - n, "n%u TXT \"%u\"\n", i, i == changed ? 100000 + serial : i);
    sec_file("d", "d.test.", serial, g_lines);
}
static void many_file(unsigned serial) {         /* (no $ORIGIN: for many zones) */
    char p[300];
    snprintf(p, sizeof(p), "%s/t", g_dir);
    FILE *const f = fopen(p, "w");
    CHECK(f && fprintf(f, "$TTL 300\n@ SOA ns1 h %u 3600 600 86400 60\n@ NS ns1\nns1 A 192.0.2.1\n", serial) > 0);
    for (int i = 0; i < 100; i++) fprintf(f, "n%d TXT \"text %d of the zone\"\n", i, i);
    fclose(f);
}
static void differences(void) {
    const char *const V = "__default__";
    uint8_t one[KRS_ID_LEN], two[KRS_ID_LEN], id[KRS_ID_LEN];
    zone_file("p", "p.test.", 1, 2);
    d_file(1, 5);
    const uint64_t d = D.def[1];
    conf(DIFFS(""), g_dir, g_dir);
    while (D.def[1] == d) CHECK(frame(20000) == 1);
    whole(1, 1);
    settled();
    take_before(0, "d.test.", one);
    /* another version: a difference is said behind it, to each feed that has the zone.  Who has the version before gets it, and everybody else the whole zone */
    d_file(2, 7);
    reload_zone(V, "d.test.");
    settled();
    const known_t *const k = known(0, "d.test."), *const k1 = known(1, "d.test.");
    CHECK(right(0, V, "d.test.") && k->diff && memcmp(k->from, one, 48) == 0 && k->dsize < k->size / 10 && k1->diff && memcmp(k1->from, one, 48) == 0);
    memcpy(two, k->id, 48);
    ask_has(0, "d.test.", one);
    CHECK(stream(id) == CTL_KCR_OK && g_kind == CTL_KCR_KRD1 && g_age == 0 && g_stream.n == k->dsize && memcmp(id, two, 48) == 0 && leads_to(two));
    ask_has(1, "d.test.", one);
    CHECK(stream(id) == CTL_KCR_OK && g_kind == CTL_KCR_KRD1);
    ask_has(0, "d.test.", known(0, "p.test.")->id);
    CHECK(stream(id) == CTL_KCR_OK && g_kind == CTL_KCR_WHOLE && memcmp(id, two, 48) == 0);
    ask_has(0, "d.test.", two);
    CHECK(stream(id) == CTL_KCR_OK && g_kind == CTL_KCR_WHOLE);
    CHECK(none_kept() && unpinned(V, "d.test."));
    /* only the last step; two publications in a row are one step */
    take_before(0, "d.test.", id);
    hold(true);
    d_file(3, 9);
    reload_zone(V, "d.test.");
    d_file(4, 11);
    reload_zone(V, "d.test.");
    hold(false);
    settled();
    CHECK(k->diff && memcmp(k->from, two, 48) == 0);
    ask_has(0, "d.test.", one);
    CHECK(stream(id) == CTL_KCR_OK && g_kind == CTL_KCR_WHOLE);
    ask_has(0, "d.test.", two);
    CHECK(stream(id) == CTL_KCR_OK && g_kind == CTL_KCR_KRD1 && leads_to(k->id));
    /* too much of the zone is another one: whole */
    sec_file("d", "d.test.", 5, "");
    reload_zone(V, "d.test.");
    settled();
    CHECK(right(0, V, "d.test.") && !k->diff);
    d_file(6, 1);
    reload_zone(V, "d.test.");
    settled();
    CHECK(right(0, V, "d.test.") && !k->diff);
    /* other settings between two versions: none; and then again */
    hold(true);                                  /* (with a look between them there are two versions, and a difference from the first of them) */
    d_file(7, 3);
    conf(DIFFS("allow-transfer { 192.0.2.7; };"), g_dir, g_dir);
    reload_zone(V, "d.test.");
    hold(false);
    settled();
    CHECK(right(0, V, "d.test.") && !k->diff);
    d_file(8, 4);
    reload_zone(V, "d.test.");
    settled();
    CHECK(right(0, V, "d.test.") && k->diff);
    /* a reload that brings both another configuration and another version of the zone, with the same settings: a difference as well */
    d_file(81, 5);
    conf(DIFFS("allow-transfer { 192.0.2.7; };") "zone \"q.test\" { type master; file \"%s/p\"; };\n", g_dir, g_dir, g_dir);
    settled();
    CHECK(right(0, V, "d.test.") && k->serial == 81 && k->diff);
    /* the new version takes longer to be read than an old one is kept (a zone of millions of records) */
    d_file(90, 6);
    atomic_store(&t_read_ms, 2300);
    reload_zone(V, "d.test.");
    for (int i = 0; i < 200 && !right(0, V, "d.test."); i++) (void)frame(50);
    settled();
    CHECK(right(0, V, "d.test.") && k->diff && atomic_load(&t_read_ms) == 0);
    /* all differences together have a limit: the oldest one goes, and that is said */
    size_t at = (size_t)snprintf(g_lines, sizeof(g_lines), "%s", RC);
    for (int i = 0; i < 40; i++) at += (size_t)snprintf(g_lines + at, sizeof(g_lines) - at, "zone \"e%d.test\" { type master; file \"%s/t\"; };\n", i, g_dir);
    (void)snprintf(g_lines + at, sizeof(g_lines) - at, "publish-feed \"with\" { peers { r1; }; };\n");
    many_file(1);
    conf("%s", g_lines);
    settled();
    CHECK(count(0) == 40);
    many_file(2);
    unsigned with = 0;
    const unsigned frames = D.diffs[0];
    for (int i = 0; i < 40; i++) {
        char z[24];
        snprintf(z, sizeof(z), "e%d.test.", i);
        reload_zone(V, z);
    }
    settled();
    for (int i = 0; i < 40; i++) {
        char z[24];
        snprintf(z, sizeof(z), "e%d.test.", i);
        CHECK(right(0, V, z));
        with += known(0, z)->diff;
    }
    CHECK(with >= 5 && with < 40 && D.diffs[0] - frames == 40 + (40 - with) && known(0, "e39.test.")->diff);
    kept_order();
    conf(DIFFS(""), g_dir, g_dir);
    settled();
    /* a zone that goes while its version is kept; versions that nobody looks at (no karidns-ctrl) */
    d_file(100, 1);
    reload_zone(V, "d.test.");
    conf(RC "zone \"p.test\" { type master; file \"%s/p\"; }; publish-feed \"with\" { peers { r1; }; };\n", g_dir);
    settled();
    CHECK(!known(0, "d.test.") && none_kept() && !X.head && X.bytes == 0);
    conf(DIFFS(""), g_dir, g_dir);
    settled();
    drop();
    d_file(101, 2);
    reload_zone(V, "d.test.");
    CHECK(none_kept());
    hands();
    send_out(ctl_kcr_put_hello, NULL, 0);
    whole(0, 1);
    settled();
    CHECK(right(0, V, "d.test.") && !known(0, "d.test.")->diff);
    /* karidns-ctrl goes while a difference is made: it ends there, nothing of it is left, and the next one gets the zone */
    d_file(102, 4);
    atomic_store(&t_diff, 1);
    reload_zone(V, "d.test.");
    for (int i = 0; i < 1000 && atomic_load(&t_diff) != 2; i++) (void)frame(10);
    CHECK(atomic_load(&t_diff) == 2);
    drop();
    atomic_store(&t_diff, 3);
    CHECK(none_kept());
    atomic_store(&t_diff, 0);
    hands();
    send_out(ctl_kcr_put_hello, NULL, 0);
    whole(0, 1);
    settled();
    CHECK(right(0, V, "d.test.") && known(0, "d.test.")->serial == 102 && !known(0, "d.test.")->diff);
    /* more than may be kept: the next one is not, and it goes whole */
    zone_file("big", "big.test.", 2, 30000);
    conf(RC "zone \"d.test\" { type master; file \"%s/d\"; }; zone \"big.test\" { type master; file \"%s/big\"; }; publish-feed \"with\" { peers { r1; }; };\n", g_dir, g_dir);
    settled();
    const unsigned n = D.diffs[0];
    zone_file("big", "big.test.", 3, 30000);
    reload_zone(V, "big.test.");
    pthread_mutex_lock(&K.mu);
    const bool full = K.n == 0 || K.bytes >= KEEP_BYTES;      /* (alone it is kept, whatever its size) */
    pthread_mutex_unlock(&K.mu);
    d_file(103, 3);
    reload_zone(V, "d.test.");
    for (int i = 0; i < 600 && !(right(0, V, "big.test.") && right(0, V, "d.test.")); i++) (void)frame(100);      /* (a zone of 30,000 records takes its time under a sanitizer) */
    settled();
    CHECK(full && right(0, V, "d.test.") && right(0, V, "big.test.") && !known(0, "big.test.")->diff && D.diffs[0] <= n + 1 && none_kept());
}

/* what the thread says of a feed, as soon as it is in this state */
static repl_status_t *status_is(const char *feed, repl_status_state_t state, const char *why) {
    static repl_status_t s[REPL_STATUS_MAX];
    for (int i = 0; i < 400; i++) {
        const size_t n = repl_pub_status(s);
        for (size_t k = 0; k < n; k++) if (strcmp(s[k].feed, feed) == 0 && s[k].state == state && strstr(s[k].why, why)) return &s[k];
        (void)frame(REPL_NEWS_MS);
    }
    const size_t n = repl_pub_status(s);
    for (size_t k = 0; k < n; k++) printf("status %s: %d %s\n", s[k].feed, (int)s[k].state, s[k].why);
    CHECK(!"the state");
    return NULL;
}

/* ---- a relay (docs/kdctl1-spec.md 13.5) ---- */
#define RELAY(more) RC more "replicate \"from\" { upstreams { \"up\" 192.0.2.9; }; }; replicate \"other\" { upstreams { \"up\" 192.0.2.8; }; }; publish-feed \"on\" { peers { r1; }; replicated \"from\"; }; publish-feed \"own\" { peers { r1; }; };\n"
/* a replica with the settings that came with it; the data comes with arrives() */
static zone_db_entry_t *replica_of(const char *name, const char *feed) {
    const char *const V = "__default__";
    zone_db_entry_t *const e = replica_entry_new(acquire_config_snapshot(), V, name, feed);
    zone_ext_shared_t *const sh = settings_of("allow-transfer { none; };\n");
    uint8_t held = 0;
    CHECK(e);
    pthread_mutex_lock(&e->writer_lock);
    CHECK(!zone_rx_settings_apply_locked(e, sh));
    pthread_mutex_unlock(&e->writer_lock);
    const replica_change_t c = { .view = V, .add = &e, .nadd = 1, .held = &held };
    CHECK(snapshot_apply_replicas(&c) == 0 && held == REPLICA_NAME_FREE);
    return e;
}
static zone_db_entry_t *replica(const char *name) { return replica_of(name, "from"); }
static void replica_with(const char *name, unsigned serial, const char *more) {      /* as image_of() makes it: the serial is a multiple of 250 */
    arrives("__default__", name, "m1", serial, more);
    zone_db_entry_t *const e = entry_of("__default__", name);
    atomic_store(&zone_x(e)->replica_confirmed, dns_mono_ms());
    atomic_store(&e->expire_at, 0);
    atomic_store(&e->last_successful_transfer, time(NULL));
}
static void replica_has(const char *name, unsigned serial) { replica_with(name, serial, ""); }
static bool as_up(const char *name) {            /* karidns-ctrl has it with the id of the upstream */
    const known_t *const k = known(0, name);
    const uz_t *const z = uz(&U[0], name);
    return k && k->there && k->serial == z->serial && k->size == z->s.n && memcmp(k->id, z->id, 48) == 0;
}
static bool not_there(const char *name) { const known_t *const k = known(0, name); return k && !k->there; }
static void relay(void) {
    uint8_t id[KRS_ID_LEN];
    const uint64_t d = D.def[0];
    const char *const V = "__default__";
    zone_file("p", "p.test.", 1, 2);
    conf(RELAY("zone \"p.test\" { type master; file \"%s/p\"; };\n"), g_dir);
    while (D.def[0] == d) CHECK(frame(20000) == 1);
    memset(D.gone, 0, sizeof(D.gone));
    whole(1, 1);
    CHECK(wait_log("'on' has had no complete set for 0 s: its replicate has not had a whole list since the start", 1));
    settled();
    CHECK(D.whole[0] == 0 && count(0) == 0 && count(1) == 1 && right(1, V, "p.test."));
    const repl_status_t *st = status_is("on", REPL_ST_NO_LIST, "its replicate has not had a whole list since the start");
    CHECK(st->relay && st->zones == 0 && st->age == CTL_AGE_NONE && st->whole == 0);
    st = status_is("own", REPL_ST_OK, "");
    CHECK(!st->relay && st->zones == 1 && !st->unavailable && st->age == 0 && st->whole && !st->why[0] && strcmp(st->view, V) == 0);
    /* a manifest, and none of its zones is here: all names, and the age that says that nobody may have the list */
    has(&U[0], "a.test.", 250, 0, NULL);
    has(&U[0], "b.test.", 250, 0, NULL);
    has(&U[0], "x.test.", 250, 0, NULL)->there = false;
    y_manifest(7);
    whole(0, 1);
    CHECK(count(0) == 3 && not_there("a.test.") && not_there("b.test.") && not_there("x.test.") && D.age[0] == CTL_AGE_NONE);
    st = status_is("on", REPL_ST_NO_LIST, "none of its zones is here");
    CHECK(st->zones == 3 && st->unavailable == 3 && st->refused == 0);
    /* they come: the ids of the upstream.  The age is that of the manifest, and never 0 */
    zone_db_entry_t *const a = replica("a.test.");
    (void)replica("b.test.");
    replica_has("a.test.", 250);
    replica_has("b.test.", 250);
    settled();
    CHECK(count(0) == 3 && as_up("a.test.") && as_up("b.test.") && not_there("x.test.") && D.age[0] >= 7 && D.age[0] < 60);
    y_confirmed(0);
    settled();
    CHECK(D.age[0] == 1);
    st = status_is("on", REPL_ST_BEHIND, "x.test. is unavailable");
    CHECK(st->unavailable == 1 && st->age <= 5);
    y_confirmed(500);
    st = status_is("on", REPL_ST_STALE, "no upstream");
    CHECK(st->age >= 500 && st->age < 560);
    y_again();
    for (int i = 0; i < 500 && D.age[0] >= 500; i++) (void)frame(REPL_NEWS_MS);
    CHECK(D.age[0] < 60);
    y_confirmed(0);
    ask(0, "a.test.");
    CHECK(stream(id) == CTL_KCR_OK && memcmp(id, uz(&U[0], "a.test.")->id, 48) == 0);
    ask(0, "x.test.");
    CHECK(stream(id) == CTL_KCR_NOT_THERE);
    ask(0, "p.test.");
    CHECK(stream(id) == CTL_KCR_NOT_THERE);
    /* a new manifest waits for its zones for a while; the old version of one that does not come is given to nobody */
    unsigned w = D.whole[0];
    has(&U[0], "a.test.", 500, 0, NULL);
    int64_t t = dns_mono_ms();
    y_manifest(0);
    while (dns_mono_ms() - t < RELAY_WAIT_MS / 2) (void)frame(REPL_NEWS_MS);
    CHECK(D.whole[0] == w && (known(0, "a.test.")->there || dns_mono_ms() - t >= RELAY_WAIT_MS));      /* (until then nothing is said of it) */
    whole(0, w + 1);
    CHECK(dns_mono_ms() - t >= RELAY_WAIT_MS && not_there("a.test.") && as_up("b.test.") && D.gone[0] == 0);
    ask(0, "a.test.");
    CHECK(stream(id) == CTL_KCR_NOT_THERE);
    replica_has("a.test.", 500);
    whole(0, w + 2);
    CHECK(as_up("a.test."));
    /* a newer version than that of the manifest neither */
    settled();
    replica_has("a.test.", 750);
    settled();
    CHECK(not_there("a.test.") && D.gone[0] == 0);
    has(&U[0], "a.test.", 750, 0, NULL);
    y_manifest(0);
    settled();
    CHECK(as_up("a.test."));
    /* the next version is being installed: the others do not wait */
    pthread_mutex_lock(&a->writer_lock);
    has(&U[0], "x.test.", 250, 0, NULL);
    has(&U[0], "a.test.", 1000, 0, NULL);
    (void)replica("x.test.");
    y_manifest(0);
    replica_has("x.test.", 250);
    for (int i = 0; i < 500 && !as_up("x.test."); i++) (void)frame(REPL_NEWS_MS);
    CHECK(as_up("x.test."));
    pthread_mutex_unlock(&a->writer_lock);
    replica_has("a.test.", 1000);
    settled();
    CHECK(as_up("a.test.") && as_up("b.test."));
    /* a zone that was confirmed earlier than the manifest; and later again */
    y_confirmed(0);                              /* (FRESH confirms the zones too, dns_repl_sub.c does that) */
    atomic_store(&zone_x(entry_of(V, "b.test."))->replica_confirmed, Y.r.confirmed);
    atomic_store(&zone_x(a)->replica_confirmed, dns_mono_ms() - 90000);
    y_confirmed(0);
    atomic_store(&zone_x(entry_of(V, "b.test."))->replica_confirmed, Y.r.confirmed);
    CHECK(says_age("a.test.", true, 90) && says_age("b.test.", false, 0));
    atomic_store(&zone_x(a)->replica_confirmed, dns_mono_ms() - 200000);
    y_confirmed(0);
    atomic_store(&zone_x(entry_of(V, "b.test."))->replica_confirmed, Y.r.confirmed);
    CHECK(says_age("a.test.", true, 200));
    (void)status_is("on", REPL_ST_STALE, "nobody has confirmed a.test. for 20");
    y_confirmed(0);
    atomic_store(&zone_x(a)->replica_confirmed, Y.r.confirmed);
    atomic_store(&zone_x(entry_of(V, "b.test."))->replica_confirmed, Y.r.confirmed);
    CHECK(says_age("a.test.", false, 0));
    /* ... and it cannot be looked at now: the younger age of the others does not come before what is said of this one, which would be taken for as young */
    y_confirmed(700);
    for (int i = 0; i < 500 && D.age[0] < 700; i++) (void)frame(REPL_NEWS_MS);
    CHECK(D.age[0] >= 700);
    pthread_mutex_lock(&a->writer_lock);
    atomic_store(&zone_x(a)->replica_confirmed, dns_mono_ms() - 90000);
    y_confirmed(0);
    atomic_store(&zone_x(entry_of(V, "b.test."))->replica_confirmed, dns_mono_ms());
    settled();
    settled();
    const uint32_t age_was = D.age[0];
    pthread_mutex_unlock(&a->writer_lock);
    CHECK(age_was >= 700 && says_age("a.test.", true, 90));
    settled();
    CHECK(D.age[0] < 60);
    y_confirmed(0);
    atomic_store(&zone_x(a)->replica_confirmed, dns_mono_ms());
    atomic_store(&zone_x(entry_of(V, "b.test."))->replica_confirmed, dns_mono_ms());
    CHECK(says_age("a.test.", false, 0));
    /* several of them, and with other times: every one is said before the younger age */
    static const char *const THREE[] = { "a.test.", "b.test.", "x.test.", NULL };
    y_confirmed(700);
    for (int i = 0; i < 500 && D.age[0] < 700; i++) (void)frame(REPL_NEWS_MS);
    CHECK(D.age[0] >= 700);
    for (int i = 0; i < 3; i++) atomic_store(&zone_x(entry_of(V, THREE[i]))->replica_confirmed, dns_mono_ms() - 90000 - i * 10000);
    g_first = THREE;
    y_confirmed(0);
    CHECK(says_age("a.test.", true, 90) && says_age("b.test.", true, 100) && says_age("x.test.", true, 110));
    settled();
    CHECK(D.age[0] < 60);
    g_first = NULL;
    for (int i = 0; i < 3; i++) atomic_store(&zone_x(entry_of(V, THREE[i]))->replica_confirmed, dns_mono_ms());
    y_confirmed(0);
    CHECK(says_age("a.test.", false, 0) && says_age("b.test.", false, 0) && says_age("x.test.", false, 0));
    /* the list comes before the new version of a zone, as always: that follows the one that karidns-ctrl knows, and goes as a difference */
    d_file(250, 5);
    g_extra = g_lines;
    has(&U[0], "d.test.", 250, 0, NULL);
    (void)replica("d.test.");
    y_manifest(0);
    replica_with("d.test.", 250, g_lines);
    settled();
    const known_t *const kd = known(0, "d.test.");
    CHECK(as_up("d.test."));
    uint8_t one[KRS_ID_LEN];
    memcpy(one, kd->id, sizeof(one));
    atomic_store(&t_wait, 60000);
    d_file(500, 7);
    has(&U[0], "d.test.", 500, 0, NULL);
    w = D.whole[0];
    y_manifest(0);
    settled();
    settled();
    CHECK(kd->there && kd->serial == 250 && D.whole[0] == w);
    replica_with("d.test.", 500, g_lines);
    whole(0, w + 1);
    settled();
    CHECK(as_up("d.test.") && kd->diff && memcmp(kd->from, one, 48) == 0 && kd->dsize < kd->size / 10);
    atomic_store(&zone_x(entry_of(V, "d.test."))->replica_confirmed, dns_mono_ms() - 1800000);
    ask_has(0, "d.test.", one);
    CHECK(stream(id) == CTL_KCR_OK && g_kind == CTL_KCR_KRD1 && g_age >= 1800 && g_age <= 1810);
    atomic_store(&zone_x(entry_of(V, "d.test."))->replica_confirmed, 0);
    ask(0, "d.test.");
    CHECK(stream(id) == CTL_KCR_OK && g_kind == CTL_KCR_WHOLE && g_age == CTL_AGE_NONE);
    atomic_store(&zone_x(entry_of(V, "d.test."))->replica_confirmed, dns_mono_ms());
    /* other settings with the new data: no difference, which nobody could use */
    pthread_mutex_lock(&entry_of(V, "d.test.")->writer_lock);
    zone_ext_shared_unref(zone_rx_settings_apply_locked(entry_of(V, "d.test."), settings_of("allow-transfer { 192.0.2.78; };\n")));
    pthread_mutex_unlock(&entry_of(V, "d.test.")->writer_lock);
    d_file(750, 9);
    has(&U[0], "d.test.", 750, 0, "allow-transfer { 192.0.2.78; };\n");
    const unsigned nd = D.diffs[0];
    y_manifest(0);
    replica_with("d.test.", 750, g_lines);
    settled();
    CHECK(as_up("d.test.") && !kd->diff && D.diffs[0] == nd);
    atomic_store(&t_wait, 600);
    g_extra = "";
    has_not(&U[0], "d.test.");
    /* a zone that another feed has here, or none: it is no zone of this feed, and nobody looks at it again and again */
    has(&U[0], "o.test.", 250, 0, NULL);
    (void)replica_of("o.test.", "other");
    arrives(V, "o.test.", "m1", 250, "");
    w = D.whole[0];
    y_manifest(0);
    whole(0, w + 1);
    settled();
    CHECK(not_there("o.test.") && !known(0, "d.test."));
    (void)status_is("on", REPL_ST_REFUSED, "o.test. is another zone of this server");
    const unsigned looks = atomic_load(&t_looks);
    for (t = dns_mono_ms(); dns_mono_ms() - t < 2500;) (void)frame(REPL_NEWS_MS);
    CHECK(atomic_load(&t_looks) == looks);
    has_not(&U[0], "o.test.");
    y_manifest(0);
    settled();
    memset(D.gone, 0, sizeof(D.gone));
    CHECK(count(0) == 3 && as_up("a.test.") && as_up("b.test."));
    /* it expires here, and is there again */
    acquire_config_snapshot()->serve_stale = false;
    atomic_store(&a->expire_at, time(NULL) - 5);
    settled();
    CHECK(not_there("a.test."));
    atomic_store(&a->expire_at, 0);
    settled();
    CHECK(as_up("a.test."));
    /* a zone { } of this server takes a name: the feed has it still, and nobody deletes it */
    zone_file("b", "b.test.", 9, 1);
    conf(RELAY("zone \"p.test\" { type master; file \"%s/p\"; }; zone \"b.test\" { type master; file \"%s/b\"; };\n"), g_dir, g_dir);
    settled();
    CHECK(count(0) == 3 && not_there("b.test.") && as_up("a.test.") && D.gone[0] == 0 && count(1) == 2 && right(1, V, "b.test."));
    st = status_is("on", REPL_ST_REFUSED, "b.test. is another zone of this server");
    CHECK(st->refused == 1 && st->unavailable == 1 && st->zones == 3);
    /* a name leaves the feed: that one goes */
    has_not(&U[0], "x.test.");
    y_manifest(0);
    settled();
    CHECK(count(0) == 2 && !known(0, "x.test.") && D.gone[0] == 1 && as_up("a.test."));
    /* a new karidns-ctrl hears of all of them */
    drop();
    (void)status_is("own", REPL_ST_NO_LIST, "karidns-ctrl is not connected");
    conf(RELAY("zone \"p.test\" { type master; file \"%s/p\"; }; zone \"b.test\" { type master; file \"%s/b\"; };\n") "publish-feed \"later\" { peers { r1; }; };\n", g_dir, g_dir);
    (void)status_is("later", REPL_ST_NO_LIST, "karidns-ctrl is not connected");      /* (nobody has looked at this feed yet) */
    hands();
    send_out(ctl_kcr_put_hello, NULL, 0);
    whole(0, 1);
    CHECK(count(0) == 2 && as_up("a.test.") && not_there("b.test.") && D.age[0] >= 1 && D.age[0] < 60);
    /* no memory */
    for (int i = 1; i < 6; i++) {
        settled();
        w = D.whole[0];
        has(&U[0], "a.test.", 1000 + 250 * (unsigned)i, 0, NULL);
        atomic_store(&t_no_memory, i);
        y_manifest(0);
        replica_has("a.test.", 1000 + 250 * (unsigned)i);
        whole(0, w + 1);
        atomic_store(&t_no_memory, 0);
        settled();
        CHECK(as_up("a.test.") && D.gone[0] == 0);
    }
    /* the replicate has no list any more; and another one, in which a name is missing: that one goes */
    w = D.whole[0];
    pthread_mutex_lock(&Y.mu);
    Y.on = false;
    pthread_mutex_unlock(&Y.mu);
    settled();
    CHECK(D.gone[0] == 0 && count(0) == 2 && D.whole[0] == w);
    has_not(&U[0], "b.test.");
    y_manifest(0);
    settled();
    CHECK(D.gone[0] == 1 && count(0) == 1 && as_up("a.test."));
    /* the last zone leaves the feed: a list without any zone is as right as every other one */
    w = D.whole[0];
    has_not(&U[0], "a.test.");
    y_manifest(0);
    whole(0, w + 1);
    CHECK(count(0) == 0 && D.gone[0] == 2 && D.age[0] >= 1 && D.age[0] < 60);
    CHECK(Y.refs == 1);
}

#define DBSEC "options { database { driver sqlite3; database-file \"/x\"; loader-user \"l\"; }; remote-control { listen-on { 192.0.2.1; }; user \"p3\"; tx-user \"p4\"; }; };\n" \
           "view \"src\" { match-clients { 192.0.2.1; }; database none; " SLAVE("s", "") SLAVE("c1", "catalog-zone yes; ") " };\n" \
           "view \"db\" { " SLAVE("h", "") "publish-feed \"with\" { peers { r1; }; secondaries yes; }; publish-feed \"plain\" { peers { r1; }; }; };\n"
/* Secondary zones of the database.  Here they are zones of the view "src" */
static void secondaries_db(void) {
    pthread_mutex_lock(&B.mu);
    B.n = 0;
    B.no_b = true;
    pthread_mutex_unlock(&B.mu);
    sec_file("h", "h.test.", 1, "");
    sec_file("s", "s.test.", 1, "");
    sec_file("c1", "c1.test.", 1, V2);
    b_set("s.test.", 1, 11);
    b_batch(NULL);
    const uint64_t d = D.def[0];
    conf(DBSEC, g_dir, g_dir, g_dir);
    while (D.def[0] == d) CHECK(frame(20000) == 1);
    whole(0, 1);
    whole(1, 1);
    CHECK(count(0) == 2 && right_db(0, "s.test.") && right(0, "db", "h.test.") && count(1) == 1 && right_db(1, "s.test."));
    /* a primary zone becomes a secondary one.  The batch is over, and the new entry is in no snapshot yet: it has not gone, only its data */
    unsigned g0 = D.gone[0], g1 = D.gone[1];
    B.nowhere = true;
    b_set("s.test.", DBREG_FEED_SECONDARY, 0);
    b_batch(NULL);
    whole(0, 2);
    whole(1, 2);
    CHECK(D.gone[0] == g0 && count(0) == 2 && !known(0, "s.test.")->there && D.gone[1] == g1 + 1 && count(1) == 0);
    B.nowhere = false;
    job_published("db", "s.test.");              /* its first transfer */
    whole(0, 3);
    CHECK(known(0, "s.test.")->there && known(0, "s.test.")->serial == 1 && D.gone[0] == g0);
    /* a catalog zone of the database: its members first */
    zone_db_entry_t *const c = entry_of("src", "c1.test.");
    CHECK(atomic_load(&zone_x(c)->catalog_made) == atomic_load(&c->publish_order));      /* (its file was read at the start) */
    atomic_store(&zone_x(c)->catalog_made, 0);
    b_set("c1.test.", DBREG_FEED_CATALOG, 0);
    b_batch(NULL);
    CHECK(wait_log("'with' has had no complete set for 0 s: the members of the catalog zone 'c1.test.' are not made", 2));
    settled();
    CHECK(D.whole[0] == 3);
    atomic_store(&zone_x(c)->catalog_made, atomic_load(&c->publish_order));
    whole(0, 4);
    CHECK(count(0) == 3 && known(0, "c1.test.")->there && count(1) == 0);
    /* a secondary zone of the configuration hides a primary one of the database: a feed without secondary zones has the name, and does not get the other zone */
    b_set("h.test.", 0, DBREG_FEED_NEVER);
    b_batch(NULL);
    settled();
    CHECK(right(0, "db", "h.test.") && count(1) == 1 && !known(1, "h.test.")->there);
    /* it is old in the one feed; in the other one it is unavailable, and has no age (take() looks) */
    refreshed(entry_of("db", "h.test."), 0, 400);
    CHECK(says_age("h.test.", true, 400) && !known(1, "h.test.")->old);
    uint8_t id[KRS_ID_LEN];
    ask(1, "h.test.");
    CHECK(stream(id) == CTL_KCR_NOT_THERE);
    ask(0, "h.test.");
    CHECK(stream(id) == CTL_KCR_OK);
    g1 = D.gone[1];
    b_del("h.test.");
    b_del("c1.test.");
    b_batch(NULL);
    settled();
    CHECK(count(0) == 2 && right(0, "db", "h.test.") && count(1) == 0 && D.gone[1] == g1 + 1);
    /* and a primary zone again, which is not old any more */
    refreshed(entry_of("src", "s.test."), 0, 200);
    job_published("db", "s.test.");
    CHECK(says_age("s.test.", true, 200));
    g0 = D.gone[0];
    b_set("s.test.", 1, 12);
    b_batch(NULL);
    settled();
    CHECK(D.gone[0] == g0 && right_db(0, "s.test.") && right_db(1, "s.test.") && says_age("s.test.", false, 0));
}

/* Every allocation fails once, in a reload and in a zone: it is tried again, and the set is whole in the end */
static void memory(void) {
    for (int i = 1; i < 14; i++) {
        const unsigned w = D.whole[0];
        zone_file("b", "b.test.", (unsigned)i, 2);
        atomic_store(&t_no_memory, i);
        conf(RC ZONES "publish-feed \"all\" { peers { r%d; }; };", DIRS, i);
        while (strcmp(D.feed[0], "all") != 0) CHECK(frame(20000) == 1);
        whole(0, i == 1 ? 1 : w + 1);
        CHECK(right(0, "__default__", "b.test.") && known(0, "b.test.")->serial == (unsigned)i && count(0) == 4);
        atomic_store(&t_no_memory, 0);
    }
    for (int i = 1; i < 8; i++) {
        const unsigned w = D.whole[0];
        krs_test_fail_hash = false;
        zone_file("b", "b.test.", 100 + (unsigned)i, 2);
        reload_zone("__default__", "b.test.");
        whole(0, w + 1);
        CHECK(right(0, "__default__", "b.test."));
    }
}

/* Publications without end, more than there is room for, while the first list is made: it comes all the same.  (Queries for zones that are not in memory made that many, 20,000 a second, and the zones
 * that had been looked at were always looked at again before the others) */
static atomic_bool t_storm;
static void *storm_thread(void *arg) {
    char n[32];
    (void)arg;
    for (unsigned i = 0; atomic_load(&t_storm); i++) {
        snprintf(n, sizeof(n), "s%u.test.", i % 200);
        published("db", n);
        if (i % 500 == 0) usleep(1000);
    }
    return NULL;
}
static void storm(void) {
    static char text[40000];
    pthread_t t;
    char n[32];
    snprintf(text, sizeof(text), "%s/t", g_dir);
    FILE *const f = fopen(text, "w");
    CHECK(f && fprintf(f, "$TTL 300\n@ SOA ns1 h 1 3600 600 86400 60\n@ NS ns1\nns1 A 192.0.2.1\n") > 0);
    fclose(f);
    pthread_mutex_lock(&B.mu);
    B.n = 0;
    pthread_mutex_unlock(&B.mu);
    size_t at = (size_t)snprintf(text, sizeof(text), "options { database { driver sqlite3; database-file \"/x\"; loader-user \"l\"; }; remote-control { listen-on { 192.0.2.1; }; user \"p3\"; tx-user \"p4\"; }; };\n"
                                 "view \"src\" { match-clients { 192.0.2.1; }; database none;\n");
    const int cwd = open(".", O_RDONLY | O_DIRECTORY);      /* (the names of the files are short: a statement has a limit, and the directory can be anywhere) */
    CHECK(cwd >= 0 && chdir(g_dir) == 0);
    for (int i = 0; i < 200; i++) at += (size_t)snprintf(text + at, sizeof(text) - at, "zone \"s%d.test\" { type master; file \"t\"; };\n", i);
    snprintf(text + at, sizeof(text) - at, "};\nview \"db\" { publish-feed \"storm\" { peers { r1; }; }; };\n");
    for (int i = 0; i < 200; i++) snprintf(n, sizeof(n), "s%d.test.", i), b_set(n, true, 1000 + (uint64_t)i);
    B.slow = true;
    atomic_store(&t_storm, true);
    CHECK(pthread_create(&t, NULL, storm_thread, NULL) == 0);
    conf("%s", text);
    while (strcmp(D.feed[0], "storm") != 0) CHECK(frame(20000) == 1);
    whole(0, D.whole[0] + 1);
    CHECK(count(0) == 201);                      /* (and the one that the walk has always) */
    /* a zone that changes meanwhile is found: by its name, or by the walk when that is lost */
    b_set("s7.test.", true, 5000);
    const unsigned said = D.said[0];
    while (D.said[0] == said) CHECK(frame(20000) == 1);
    whole(0, D.whole[0] + 1);
    CHECK(fchdir(cwd) == 0 && close(cwd) == 0);
    atomic_store(&t_storm, false);
    pthread_join(t, NULL);
    B.slow = false;
}

/* The box for the names is full all the time, whoever fills it, so none of 1,000 changes a second is heard: every zone is looked at all the same, again and again, each time within a bounded time */
static atomic_uint t_lost, t_not;                 /* so often the box was full, or was not, when a look had passed */
static void *full_thread(void *arg) {
    char n[32];
    (void)arg;
    for (unsigned i = 0; atomic_load(&t_storm); i++) {
        pthread_mutex_lock(&M.mu);
        const bool full = M.lost;
        pthread_mutex_unlock(&M.mu);
        if (full) {
            usleep(1000);
            continue;
        }
        for (unsigned k = 0; k < 6000; k++) {     /* (always the same half of the zones, and now and then a name that no feed has) */
            snprintf(n, sizeof(n), k % 100 ? "s%u.test." : "nobody%u.test.", (i + k) % 100);
            published("db", n);
        }
        pthread_mutex_lock(&M.mu);
        atomic_fetch_add(M.lost ? &t_lost : &t_not, 1);
        pthread_mutex_unlock(&M.mu);
    }
    return NULL;
}
static void *change_thread(void *arg) {
    char n[32];
    (void)arg;
    for (unsigned i = 0; atomic_load(&t_storm); i++) {
        snprintf(n, sizeof(n), "s%u.test.", i % 200);
        b_set(n, true, 10001 + 2 * (uint64_t)i);
        usleep(1000);
    }
    return NULL;
}
static void full(void) {
    pthread_t t, c;
    B.slow = true;
    atomic_store(&t_storm, true);
    CHECK(pthread_create(&t, NULL, full_thread, NULL) == 0 && pthread_create(&c, NULL, change_thread, NULL) == 0);
    int64_t most = 0;
    for (int round = 0; round < 5; round++) {
        unsigned was[200], left = 200;
        for (unsigned i = 0; i < 200; i++) was[i] = atomic_load(&B.looks[i]);
        const int64_t t0 = dns_mono_ms();
        while (left && dns_mono_ms() - t0 < 20000) {
            CHECK(frame(20) >= 0);
            left = 0;
            for (unsigned i = 0; i < 200; i++) left += atomic_load(&B.looks[i]) == was[i];
        }
        if (left) printf("    round %d: %u zones were not looked at in 20 s\n", round, left);
        CHECK(left == 0);
        if (dns_mono_ms() - t0 > most) most = dns_mono_ms() - t0;
    }
    printf("    (each of 200 zones, a look of 1 ms: within %lld ms; the box was full %u times and was not %u times)\n", (long long)most, atomic_load(&t_lost), atomic_load(&t_not));
    CHECK(atomic_load(&t_lost) > 0 && atomic_load(&t_not) == 0);
    atomic_store(&t_storm, false);
    pthread_join(t, NULL);
    pthread_join(c, NULL);
    B.slow = false;
}

int main(void) {
    printf("test_repl_pub\n");
    signal(SIGPIPE, SIG_IGN);
    wd_start("test_repl_pub", 280);
    snprintf(g_dir, sizeof(g_dir), "%s/repl_pub.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
    CHECK(mkdtemp(g_dir));
    zone_file("a", "a.test.", 1, 5);
    zone_file("b", "b.test.", 1, 0);
    zone_file("big", "big.test.", 1, 30000);
    repl_pub_prepare();
    repl_pub_db(&B_OPS);
    RUN(state);
    RUN(hands_before);
    RUN(first);
    RUN(news);
    RUN(wants);
    RUN(hostile);
    RUN(greedy);
    RUN(restarts);
    RUN(reloads);
    RUN(definitions);
    RUN(removed);
    RUN(tags);
    RUN(database);
    RUN(storm);
    RUN(full);
    RUN(memory);
    RUN(secondaries);
    RUN(ages);
    RUN(ages_never);
    RUN(relay);
    RUN(differences);
    RUN(secondaries_db);
    drop();
    atomic_store(&g_test_threads_stop, true);
    gc_snapshot_wait_idle();
    for (int i = 0; i < y_nold; i++) repl_manifest_free(y_old[i]);      /* (the thread has let go of the last one: ASan) */
    static const char *const F[] = { "a", "b", "big", "lost", "c", "a2", "t", "p", "s", "q", "c1", "c2", "m1", "h", "d" };
    for (size_t i = 0; i < sizeof(F) / sizeof(F[0]); i++) {
        char p[300];
        snprintf(p, sizeof(p), "%s/%s", g_dir, F[i]);
        unlink(p);
    }
    rmdir(g_dir);
    printf("test_repl_pub: all tests passed\n");
    return 0;
}
