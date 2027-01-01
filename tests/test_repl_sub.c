/*
 * test_repl_sub.c - the thread that takes the zones of other servers' feeds (src/server/xfr/dns_repl_sub.c), with real snapshots, configurations and streams.  The test is karidns-ctrl: it
 * holds the other ends of the pipes, has upstreams with zones, brings a root and what the Backend asks for, one object of a feed at a time.  Also built with TSan.
 */
#define OPENSSL_SUPPRESS_DEPRECATED 1
#include <arpa/inet.h>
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
#include <sys/wait.h>
#include <unistd.h>

#ifndef __has_feature
#define __has_feature(x) 0
#endif
#if __has_feature(thread_sanitizer)
const char *__tsan_default_options(void);
/* (the lives below end with _exit().  A reload holds the locks of all zones with received settings at once, in the order of their numbers; the sanitizer looks for deadlocks with 64 locks of a thread at
 * most, and ends the program at the next one.  test_repl_pub-tsan reloads with fewer zones and has the detection) */
const char *__tsan_default_options(void) { return "report_thread_leaks=0:detect_deadlocks=0"; }
#endif

static _Atomic int t_no_memory;                  /* the n-th allocation of dns_repl_sub.c from now fails (0: none) */
static bool t_fails(void) {
    int n = atomic_load(&t_no_memory);
    return n > 0 && atomic_fetch_sub(&t_no_memory, 1) == 1;
}
static _Atomic unsigned t_callocs;
static void *t_calloc(size_t k, size_t n) {
    atomic_fetch_add(&t_callocs, 1);
    return t_fails() ? NULL : calloc(k, n);
}
static void *t_realloc(void *p, size_t n) { return t_fails() ? NULL : realloc(p, n); }
#define REPL_SUB_TICK_MS 20
#define REPL_SUB_AGAIN_MS 30
#define REPL_SUB_AGAIN_MAX_MS 200
static atomic_int t_say = 1;
#define REPL_SUB_SAY_MS atomic_load(&t_say)
static atomic_int t_pass = 300;
#define REPL_SUB_PASS_MS atomic_load(&t_pass)
static atomic_int t_moved = 2000000000;          /* (most tests set a clock of the wall that stands still) */
#define REPL_SUB_MOVED_MS atomic_load(&t_moved)
#define REPL_SUB_STALE_S 300
#define REPL_SUB_OFF_S 3
static _Atomic size_t t_most = 1000000;
#define REPL_SUB_ZONES_MAX atomic_load(&t_most)
static atomic_int t_young = 600000;
/* (the headers first: they use the functions too) */
#include "dns_catalog_zone.h"
#include "dns_db_store.h"
#include "dns_long_work.h"
#include "dns_repl_manifest.h"
#undef REPL_YOUNG_MS
#define REPL_YOUNG_MS atomic_load(&t_young)
#include "dns_server_internal.h"
#include "dns_snapshot_rcu.h"
#include "dns_tsig_acl.h"
#include "dns_utils.h"
#include "dns_wire.h"
#include "dns_xfr_store.h"
#include "dns_zone_krs.h"
#include "dns_zone_krs_build.h"
#include "dns_zone_parser.h"
#include "dns_zone_settings.h"
static _Atomic bool t_queries;                   /* do any come? */
static bool t_give_way(struct long_work *w) { (void)w; return atomic_load(&t_queries); }
static void t_queries_watch(struct long_work *w) { w->give_way = t_give_way; }
/* the writes to the store: the process can end directly before or after each of them.  And the clock of the wall */
static int t_stop, t_points;
static void t_point(void) {
    if (++t_points == t_stop) _exit(42);
}
#define T_WRITE(type, call) do { t_point(); const type r_ = (call); t_point(); return r_; } while (0)
static int t_put(zone_db_entry_t *e, bool still) { T_WRITE(int, xfr_store_replica_put(e, still)); }
static _Atomic bool t_no_mark;                   /* ... nor what is said of a copy */
static _Atomic bool t_no_list;                   /* the record of a feed does not say which list was in force: as those of the versions before it did */
static int t_mark(zone_db_entry_t *e, uint32_t serial, time_t last_ok, bool still) {
    if (atomic_load(&t_no_mark)) return -1;
    T_WRITE(int, xfr_store_replica_mark(e, serial, last_ok, still));
}
static _Atomic bool t_no_sub;                    /* the record of a feed cannot be written */
static int t_sub(const char *view, const char *feed, time_t last_ok, const xfr_repl_list_t *list) {
    if (atomic_load(&t_no_sub)) return -1;
    if (atomic_load(&t_no_list)) list = NULL;
    T_WRITE(int, xfr_store_replica_sub(view, feed, last_ok, list));
}
static int t_delete(const char *view, const char *zone, bool (*goes)(void *, const char *, bool), void *ud) { T_WRITE(int, xfr_store_replica_delete(view, zone, goes, ud)); }
static int t_commit(void) { T_WRITE(int, xfr_store_replica_commit()); }
/* the change of a snapshot that has to wait, as when a reload began a moment ago; and what happens while the settings of a zone are read */
static _Atomic bool t_wait;
static _Atomic unsigned t_waited;
static void (*_Atomic t_meanwhile)(void);
static void (*_Atomic t_applied)(void);          /* directly after a change of the snapshot */
static int t_apply(const replica_change_t *c) {
    if (atomic_load(&t_wait)) return atomic_fetch_add(&t_waited, 1), 1;
    const int r = snapshot_apply_replicas(c);
    void (*const f)(void) = r == 0 ? atomic_exchange(&t_applied, NULL) : NULL;
    if (f) f();
    return r;
}
static zone_ext_shared_t *t_parse(const char *text, size_t len, char *err, size_t errlen) {
    void (*const f)(void) = atomic_exchange(&t_meanwhile, NULL);
    if (f) f();
    return zone_rx_settings_parse_ex(text, len, err, errlen);
}
static _Atomic unsigned t_ahead, t_not_ahead;    /* so many versions came into force while the zone was said to have the settings of a version that is still to come; and not */
static void t_install(zone_db_entry_t *e, zone_version_t *v, const zone_version_t *cur, bool keep) {
    atomic_fetch_add(atomic_load(&e->data_follows) ? &t_ahead : &t_not_ahead, 1);
    zone_install_version(e, v, cur, keep);
}
static _Atomic time_t t_now;                     /* 0: the real one */
static time_t t_time(void) { return atomic_load(&t_now) ? atomic_load(&t_now) : time(NULL); }
#define xfr_store_replica_put t_put
#define xfr_store_replica_mark t_mark
#define xfr_store_replica_sub t_sub
#define xfr_store_replica_delete t_delete
#define xfr_store_replica_commit t_commit
#define time(p) t_time()
#define calloc t_calloc
#define realloc t_realloc
/* the allocations of KRS1 while a zone comes: the n-th from its BEGIN fails (nobody else uses it then) */
static _Atomic int t_krs_fail;
static krs_build_t *t_build_new(const char *apex, uint64_t records, uint64_t bytes) {
    const int n = atomic_exchange(&t_krs_fail, 0);
    if (n) krs_test_fail_alloc = n;
    return krs_build_new(apex, records, bytes);
}
#define krs_build_new t_build_new
#define queries_watch t_queries_watch
#define snapshot_apply_replicas t_apply
#define zone_rx_settings_parse_ex t_parse
#define zone_install_version t_install
#include "../src/server/xfr/dns_repl_sub.c"
#undef calloc
#undef realloc
#undef krs_build_new
#undef queries_watch
#undef snapshot_apply_replicas
#undef zone_rx_settings_parse_ex
#undef zone_install_version
#undef time
#undef xfr_store_replica_sub
#undef xfr_store_replica_delete
#include <openssl/evp.h>
#include "ctl_test.h"
#include "no_fsync.h"                          /* (a clock of the wall that stands still, beside one that runs: a disk that takes seconds is a time that is seconds too early) */
#include "sweep_watchdog.h"

static pthread_mutex_t g_log_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_log[400000];
void syslog(int priority, const char *format, ...) {
    char b[1200];
    va_list ap;
    (void)priority;
    va_start(ap, format);
    vsnprintf(b, sizeof(b), format, ap);
    va_end(ap);
    if (!strstr(b, "[CTRL]") && !strstr(b, "another server's feed") && !strstr(b, "store.damaged")) return;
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

#include "repl_world.h"

/* --- karidns-ctrl ------------------------------------------------------------------------------------------------------------------------------------------------ */
typedef struct { uint32_t need, sub; uint8_t object, id[48], has[48], zone[256]; uint16_t zone_len; } want_t;
typedef struct {
    uint32_t num;
    char feed[64];
    unsigned nup;
    ctl_kca_up_t up[4];
    uint8_t state[48];
    uint32_t state_age, first_age;               /* of the last STATE, and of the first one */
    ctl_when_t state_when;                       /* ... the moment itself */
    bool first_had;                              /* the first one had the id of the manifest from before the start */
    unsigned states;
    up_t *from;                                  /* whose zones it has; NULL: nobody answers */
    want_t want[CTL_KCA_NEEDS];
    int nwant;
    uint64_t token;                              /* an object that has no DONE yet; 0: none */
    uint8_t object;
    char zone[256];
} csub_t;
static struct {
    int in, out;
    uint8_t *b;
    size_t len, used;
    bool greeted;
    ctl_kca_t f;
    csub_t s[17];
    unsigned nsub, npend, lists;
    csub_t pend[17];
    uint64_t token;
    unsigned done[5], needs, zone_needs;         /* the results, all together */
    int last;                                    /* the result of the last DONE */
} D;
static enum { SERVE = 0, HOLD, NOT_THERE, BREAK, WRONG_ID, BAD_OCTETS } g_mode;      /* what becomes of a need */
static const char *g_only;                       /* ... of this zone alone; the others are served */
/* ... and when it names a version that is held, a difference comes, as far as there is one that is shorter than the zone and than 1 MiB; or something that is none */
static enum { NO_DIFF = 0, DIFF, DIFF_FROM, DIFF_TO, DIFF_OCTET, DIFF_CUT, DIFF_NOTHING, DIFF_LONG } g_diff;
static unsigned g_diffs;                         /* so many were sent */

static void hands(void) {
    int a[2], b[2];
    CHECK(pipe2(a, O_NONBLOCK) == 0 && pipe2(b, O_NONBLOCK) == 0);
    uint8_t *const buf = D.b ? D.b : malloc(2 * CTL_KCA_MAX);
    memset(&D, 0, sizeof(D));
    D.b = buf;
    D.in = a[0];
    D.out = b[1];
    D.last = -1;
    repl_sub_feed(b[0], a[1]);
}
static bool g_ended;
static void put_out(const uint8_t *p, size_t n) {
    while (n && !g_ended) {
        const ssize_t k = write(D.out, p, n);
        if (k < 0 && errno == EPIPE) g_ended = true;
        else if (k < 0) usleep(200);
        else p += k, n -= (size_t)k;
    }
}
#define FRAME(...) do { uint8_t f_[CTL_KCA_MAX]; put_out(f_, __VA_ARGS__); } while (0)
static char t_file[200];
static void hello(void) {
    g_ended = false;
    hands();
    FRAME(ctl_kca_put_hello(f_));
}
static csub_t *sub_by(uint32_t num) {
    for (unsigned i = 0; i < D.nsub; i++) if (D.s[i].num == num) return &D.s[i];
    return NULL;
}
static csub_t *sub_named(const char *feed) {
    for (unsigned i = 0; i < D.nsub; i++) if (strcmp(D.s[i].feed, feed) == 0) return &D.s[i];
    return NULL;
}

static void fresh_age(const csub_t *s, uint32_t age);
static uint32_t g_age;                           /* what the upstreams say of the age of their feeds; CTL_AGE_NONE: nothing, unless a test does it */
static bool g_loose;                             /* it breaks the rules, and does not know its own objects */
static void take(void) {
    const ctl_kca_t *const f = &D.f;
    csub_t *s = sub_by(f->sub);
    switch (f->type) {
        case CTL_KCA_HELLO: break;
        case CTL_KCA_SUB: {
            csub_t *const p = &D.pend[D.npend++];
            memset(p, 0, sizeof(*p));
            p->num = f->sub;
            p->nup = f->nup;
            snprintf(p->feed, sizeof(p->feed), "%s", f->feed);
            for (unsigned i = 0; i < f->nup; i++) ctl_kca_up(f, i, &p->up[i]);
            break;
        }
        case CTL_KCA_SUBS_ARE:
            CHECK(f->sub == D.npend);
            for (unsigned i = 0; i < D.npend; i++) {      /* one that was there goes on as it is now: something can have been given to it since its SUB */
                csub_t *const p = &D.pend[i];
                if (!(s = sub_by(p->num))) continue;
                csub_t was = *s;
                was.nup = p->nup;
                memcpy(was.up, p->up, sizeof(was.up));
                memcpy(was.feed, p->feed, sizeof(was.feed));
                *p = was;
            }
            memcpy(D.s, D.pend, sizeof(D.s));
            D.nsub = D.npend;
            D.npend = 0;
            D.lists++;
            break;
        case CTL_KCA_STATE:
            CHECK(s);
            memcpy(s->state, f->id, 48);
            s->state_age = f->age;
            s->state_when = ctl_when_marked(dns_mono_ms(), 0, f->age, f->mark, CTL_MARK24);
            if (s->states == 0) s->first_age = f->age, s->first_had = f->had;
            s->states++;
            if (s->from && memcmp(s->state, s->from->id, 48) == 0 && g_age != CTL_AGE_NONE) fresh_age(s, g_age);      /* (as karidns-ctrl does it: it has the answer already) */
            break;
        case CTL_KCA_NEED: {
            CHECK(s && s->nwant < CTL_KCA_NEEDS);
            for (int i = 0; i < s->nwant; i++) CHECK(s->want[i].need != f->need && !(f->object == CTL_KCA_ZONE && s->want[i].zone_len == f->zone_len && memcmp(s->want[i].zone, f->zone, f->zone_len) == 0));
            want_t *const w = &s->want[s->nwant++];
            memset(w, 0, sizeof(*w));
            w->need = f->need;
            w->sub = f->sub;
            w->object = f->object;
            memcpy(w->id, f->id, 48);
            memcpy(w->has, f->has, 48);
            if (f->zone) memcpy(w->zone, f->zone, f->zone_len);
            w->zone_len = f->zone_len;
            D.needs++;
            D.zone_needs += f->object == CTL_KCA_ZONE;
            break;
        }
        case CTL_KCA_DONE: {
            unsigned i = 0;
            while (i < D.nsub && D.s[i].token != f->token) i++;
            CHECK(i < D.nsub || g_loose);
            if (i < D.nsub) D.s[i].token = 0;
            D.done[f->state]++;
            D.last = f->state;
            break;
        }
        default: CHECK(!"a frame of the Backend");
    }
}
/* what has come within ms: 1 a frame, 0 nothing, -1 the end */
static int frame(int ms) {
    if (!D.b) return usleep((useconds_t)ms * 1000), 0;      /* (there is no karidns-ctrl) */
    memmove(D.b, D.b + D.used, D.len - D.used);
    D.len -= D.used;
    D.used = 0;
    for (const int64_t end = dns_mono_ms() + ms;;) {
        const int n = ctl_kca_next(D.b, D.len, CTL_KCA_BACKEND, !D.greeted, &D.f);
        CHECK(n >= 0);
        if (n > 0) {
            D.used = (size_t)n;
            D.greeted = true;
            take();
            return 1;
        }
        const int64_t left = end - dns_mono_ms();
        struct pollfd p = { .fd = D.in, .events = POLLIN };
        if (left < 0 || poll(&p, 1, (int)left) <= 0) return 0;
        const ssize_t k = read(D.in, D.b + D.len, 2 * CTL_KCA_MAX - D.len);
        if (k == 0) return -1;
        if (k > 0) D.len += (size_t)k;
    }
}
static void ended(void) {
    int r;
    while ((r = frame(20000)) == 1) { }
    CHECK(r == -1);
}
static ctl_kca_zone_t g_manifest = { .age = CTL_AGE_NONE };                  /* ... and that of a manifest */
static ctl_kca_zone_t g_zone;                    /* what the BEGIN of a zone says: its age, and whether it is in the list */
static void begin(csub_t *s, const want_t *w, uint8_t object, const uint8_t *id) {
    s->token = ++D.token;
    s->object = object;
    FRAME(ctl_kca_put_begin(f_, s->token, s->num, w ? w->need : 0, object, object == CTL_KCA_ZONE ? &g_zone : object == CTL_KCA_ROOT || object == CTL_KCA_CHANGES ? &g_manifest : NULL, id, w && w->zone_len ? w->zone : NULL, w ? w->zone_len : 0));
}
static size_t g_piece = CTL_KCA_DATA_MAX;
static void data(uint64_t token, const uint8_t *p, size_t n) {
    static uint8_t b[CTL_KCA_MAX];
    while (n) {
        const size_t k = n < g_piece ? n : g_piece;
        const size_t l = ctl_kca_put_data(b, token, k);
        memcpy(b + CTL_KCA_HDR + 8, p, k);
        put_out(b, l);
        p += k;
        n -= k;
    }
}
static void end(uint64_t token, uint8_t status) { FRAME(ctl_kca_put_end(f_, token, status)); }
static void root(csub_t *s) {
    while (s->token) CHECK(frame(20000) == 1);       /* (the DONE of the last object) */
    CHECK(s->from);
    begin(s, NULL, CTL_KCA_ROOT, s->from->id);
    data(s->token, s->from->root, s->from->root_len);
    end(s->token, CTL_KCA_OK);
}
static void fresh_age(const csub_t *s, uint32_t age) { FRAME(ctl_kca_put_fresh(f_, s->num, s->from->id, age)); }
static void fresh(const csub_t *s) { fresh_age(s, 0); }

/* The difference for a need, as g_diff wants it */
static bool diff_for(const want_t *w, buf_t *d) {
    uint8_t from[48], to[48];
    if (!g_diff || w->object != CTL_KCA_ZONE || ctl_is_zero(w->has, 48)) return false;
    memcpy(from, w->has, 48);
    memcpy(to, w->id, 48);
    if (g_diff == DIFF_FROM) from[t_rand() % 48] ^= 1;
    if (g_diff == DIFF_TO) to[t_rand() % 48] ^= 1;
    if (!krd_between(w->has, w->id, from, to, d) || d->n > 1u << 20 || (g_diff == DIFF && d->n > stream_of(w->id)->n)) return false;
    if (g_diff == DIFF_OCTET) d->p[t_rand() % d->n] ^= (uint8_t)(1u << t_rand() % 8);
    if (g_diff == DIFF_CUT) d->n = t_rand() % d->n;
    if (g_diff == DIFF_NOTHING) d->n = 0;
    while (g_diff == DIFF_LONG && d->n <= 1u << 20) (void)buf_sink(d, (const uint8_t[4096]){ 0 }, 4096);
    return true;
}

/* The next object that the sub needs, when none is on its way */
static bool serve_one(csub_t *s) {
    if (s->token || !s->nwant || !s->from) return false;
    want_t w = s->want[0];
    up_t *const u = s->from;
    const uint8_t *p = NULL, *id = NULL;
    size_t n = 0;
    s->zone[0] = '\0';
    if (w.object == CTL_KCA_BUCKET) {
        for (unsigned k = 0; k < KRM_BUCKETS && !p; k++) if (krm_root_has(&u->r, k) && memcmp(u->r.id[k], w.id, 48) == 0) p = u->bucket[k].p, n = u->bucket[k].n, id = u->r.id[k];
    } else {
        uint8_t b[256];
        for (int i = 0; i < u->n && !p; i++)
            if (u->z[i].in && u->z[i].there && wire(u->z[i].name, b) == w.zone_len && memcmp(b, w.zone, w.zone_len) == 0) p = u->z[i].s.p, n = u->z[i].s.n, id = u->z[i].id, snprintf(s->zone, sizeof(s->zone), "%s", u->z[i].name);
    }
    int mode = g_only && strcmp(g_only, s->zone) != 0 ? SERVE : (int)g_mode;
    if (mode == HOLD) return false;
    memmove(s->want, s->want + 1, (size_t)--s->nwant * sizeof(w));
    if (!p || mode == NOT_THERE) {
        FRAME(ctl_kca_put_not_there(f_, w.need, w.sub));
        return true;
    }
    uint8_t other[48];
    memcpy(other, id, 48);
    if (mode == WRONG_ID) other[5] ^= 1;
    static buf_t d;
    if (mode == SERVE && memcmp(id, w.id, 48) == 0 && diff_for(&w, &d)) {
        g_diffs++;
        g_zone.kind = CTL_KCA_KRD1;
        begin(s, &w, w.object, id);
        g_zone.kind = CTL_KCA_WHOLE;
        const uint64_t t = s->token;
        data(t, d.p, d.n);
        end(t, CTL_KCA_OK);
        return true;
    }
    begin(s, &w, w.object, other);
    const uint64_t token = s->token;
    if (mode == BAD_OCTETS) {
        uint8_t *const q = malloc(n);
        memcpy(q, p, n);
        q[n / 2] ^= 0x41;
        data(token, q, n);
        free(q);
    } else {
        data(token, p, mode == BREAK ? n / 2 : n);
    }
    end(token, mode == BREAK ? CTL_KCA_BROKEN : CTL_KCA_OK);
    if (mode == BREAK) s->token = 0;
    return true;
}
/* What a relay makes of a feed: which of its names can be given on, and which of them are older than it.  It asks again only when the state is another one, so with the same state it must be the same */
static uint64_t relay_sees(const repl_relay_t *r) {
    uint64_t h = 1469598103934665603u;
    repl_cursor_t c = { 0 };
    krm_entry_t e;
    char name[DNS_NAME_TEXT_SIZE];
    size_t next;
    rcu_aux_read_lock();
    while (repl_manifest_next(r->manifest, &c, &e)) {
        CHECK(expand_wire_name_to_buffer(e.name, e.name_len, 0, &next, name, sizeof(name)) > 0);
        const zone_db_entry_t *const z = snapshot_get_zone_in_view(acquire_zone_snapshot(), "__default__", name);
        const char *const feed = z && z->source == ZONE_SRC_REPLICA ? atomic_load(&zone_xr(z)->replica_feed) : NULL;
        const bool is = feed && strcmp(feed, "one") == 0 && atomic_load(&zone_xr(z)->replica_is) == REPLICA_IS_ITS;
        const ctl_when_t when = is ? atomic_load(&zone_xr(z)->replica_confirmed) : 0;
        for (size_t i = 0; i < e.name_len; i++) h = (h ^ e.name[i]) * 1099511628211u;
        h = (h ^ is) * 1099511628211u;
        if (is && when < r->confirmed) h = (h ^ (uint64_t)when) * 1099511628211u;
    }
    rcu_aux_read_unlock();
    return h;
}
static struct { uint64_t state, sees; unsigned same, news; } g_relay;
static void relay_look(void) {
    repl_relay_t r;
    for (int i = 0; repl_relay_get("__default__", "one", &r); i++) {
        const uint64_t sees = relay_sees(&r), state = r.state;
        repl_relay_drop(&r);
        g_relay.same += state == g_relay.state && sees == g_relay.sees;
        if (state == g_relay.state && sees != g_relay.sees) {      /* (the thread can be at work: it says so when it is through) */
            CHECK(i < 1000);
            usleep(2000);
            continue;
        }
        if (state == g_relay.state) return;
        g_relay.state = state;
        g_relay.sees = sees;
        g_relay.news++;
    }
}
/* The thread of a relay: it holds what it has while the other one goes on */
static _Atomic bool g_relay_stop;
static void *relay_thread(void *arg) {
    repl_relay_t held = { 0 };
    uint64_t n = 0;
    (void)arg;
    rcu_aux_thread_pin();
    while (!atomic_load(&g_relay_stop)) {
        repl_relay_t r;
        if (repl_relay_get("__Default__", "ONE", &r)) {
            repl_cursor_t c = { 0 };
            krm_entry_t e;
            uint64_t k = 0;
            while (repl_manifest_next(r.manifest, &c, &e)) k++;
            CHECK(k == repl_manifest_count(r.manifest) && r.state != 0);
            if (held.manifest && held.state == r.state) CHECK(held.manifest == r.manifest && held.confirmed <= r.confirmed);
            n++;
        }
        if (held.manifest) repl_relay_drop(&held);
        CHECK(!held.manifest);
        held = r;
        usleep(700);
    }
    if (held.manifest) repl_relay_drop(&held);
    CHECK(n > 100);
    rcu_aux_thread_unpin();
    return NULL;
}
/* serves until nothing has been asked for ms */
static void go(int ms) {
    for (int64_t quiet = dns_mono_ms() + ms; dns_mono_ms() < quiet && !g_ended;) {
        bool any = frame(1) == 1;
        for (unsigned i = 0; i < D.nsub; i++) any = serve_one(&D.s[i]) || any;
        if (any) quiet = dns_mono_ms() + ms;
    }
    relay_look();
}
static void state_print(void) {
    printf("done %u %u %u %u, needs %u (%u zones), lists %u, ended %d\n", D.done[0], D.done[1], D.done[2], D.done[3], D.needs, D.zone_needs, D.lists, g_ended);
    for (unsigned i = 0; i < D.nsub; i++) printf("  sub %u %s: %u states, %d wanted, token %llu\n", D.s[i].num, D.s[i].feed, D.s[i].states, D.s[i].nwant, (unsigned long long)D.s[i].token);
    for (unsigned i = 0; i < D.nsub; i++)
        for (int k = 0; k < D.s[i].nwant && k < 5; k++) printf("  wanted: need %u, object %u, %02x%02x, %.*s\n", D.s[i].want[k].need, D.s[i].want[k].object, D.s[i].want[k].id[0], D.s[i].want[k].id[1],
                                                               (int)D.s[i].want[k].zone_len, (const char *)D.s[i].want[k].zone);
    const size_t n = strlen(g_log);
    printf("%s", g_log + (n > 1500 ? n - 1500 : 0));
}
/* ... until it is so */
#define UNTIL(c) do { \
        const int64_t end_ = dns_mono_ms() + 20000; \
        while (!(c) && dns_mono_ms() < end_) { \
            (void)frame(1); \
            for (unsigned i_ = 0; i_ < D.nsub; i_++) (void)serve_one(&D.s[i_]); \
        } \
        if (!(c)) state_print(); \
        CHECK(c); \
    } while (0)
static bool in_force(const csub_t *s) { return s->from && memcmp(s->state, s->from->id, 48) == 0; }

/* --- the server --------------------------------------------------------------------------------------------------------------------------------------------------- */
#define RC "options { remote-control { listen-on { 192.0.2.1; }; user \"p3\"; tx-user \"p4\"; }; };\n"
#define UP "upstreams { \"ns1\" 192.0.2.7; };"
static uint64_t g_gen;
static void in_force_now(server_config_t *c, bool published) { if (published) (void)rcu_writer_publish(&g_config_db.active, c); }
static void reload_v(const char *fmt, va_list ap) {      /* a reload as the control thread makes it.  Old configurations stay: the thread may read them.  The thread sees nothing of it before look_on() */
    char text[16384];
    vsnprintf(text, sizeof(text), fmt, ap);
    server_config_t *const c = calloc(1, sizeof(*c));
    CHECK(c && parse_named_conf(text, c) == 0);
    c->generation = c->rules_gen = ++g_gen;
    repl_sub_reload(true);
    CHECK(rebuild_zone_db_in_force(c, true, NULL, 0, in_force_now, true) >= 0 && acquire_config_snapshot() == c);
}
static void look_on(void) {
    repl_sub_reload(false);
    repl_sub_config();
}
static void reload(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    reload_v(fmt, ap);
    va_end(ap);
}
static void conf(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    reload_v(fmt, ap);
    va_end(ap);
    look_on();
}
typedef struct { bool in, data; uint32_t serial; uint64_t id; uint8_t source; bool none, secondary; time_t ok; uint32_t expire; } is_t;
static is_t zone_is(const char *view, const char *zone) {
    is_t z = { 0 };
    rcu_aux_read_lock();
    zone_db_entry_t *const e = snapshot_get_zone_in_view(acquire_zone_snapshot(), view, zone);
    if (e) {
        const zone_version_t *const v = atomic_load(&e->rcu.active);
        const zone_config_t *const c = zone_entry_config(acquire_config_snapshot(), e);
        z = (is_t){ .in = true, .data = v && v->image && v->image->n_rrs > 0, .serial = atomic_load(&e->serial), .id = e->id, .source = e->source, .secondary = e->is_secondary,
                    .ok = atomic_load(&e->last_successful_transfer), .expire = atomic_load(&e->expire) };
        z.none = c && zext(c)->rx_allow_transfer && zext(c)->allow_transfer_parsed && zext(c)->allow_transfer_parsed[0].is_deny && zext(c)->allow_transfer_parsed[0].cidr.is_any;
    }
    rcu_aux_read_unlock();
    return z;
}
#define VIEW "__default__"
static bool ahead(const char *zone) {
    rcu_aux_read_lock();
    const zone_db_entry_t *const e = snapshot_get_zone_in_view(acquire_zone_snapshot(), VIEW, zone);
    const bool is = e && atomic_load(&e->data_follows);
    rcu_aux_read_unlock();
    return is;
}
static bool served(const char *zone, uint32_t serial) {
    const is_t z = zone_is(VIEW, zone);
    return z.in && z.data && z.serial == serial && z.source == ZONE_SRC_REPLICA && z.secondary;
}

/* --- the tests ------------------------------------------------------------------------------------------------------------------------------------------------------ */

static void one_zone(void) {
    hands();                                     /* (before there is a thread: the ends wait, and newer ones close them) */
    hello();
    conf(RC "replicate \"one\" { upstreams { \"ns1\" 192.0.2.7; \"ns2\" 2001:db8::7 port 1954; }; };\nzone \"own.test\" { type master; };");
    UNTIL(D.lists == 1);
    csub_t *s = sub_named("one");
    CHECK(D.nsub == 1 && s && s->num == 1 && s->nup == 2 && strcmp(s->up[0].name, "ns1") == 0 && s->up[0].addr.family == 4 && s->up[0].addr.port == 954 && s->up[0].addr.addr[3] == 7 &&
          strcmp(s->up[1].name, "ns2") == 0 && s->up[1].addr.family == 6 && s->up[1].addr.port == 1954);
    UNTIL(s->states == 1);
    repl_relay_t r;
    CHECK(ctl_is_zero(s->state, 48) && !zone_is(VIEW, "a.test.").in && !repl_relay_get(VIEW, "one", &r) && !r.manifest);      /* (no manifest: nobody may be told anything) */
    static repl_status_t st[REPL_STATUS_MAX];
    UNTIL(repl_sub_status(st) == 1 && st[0].state == REPL_ST_NO_LIST && strcmp(st[0].why, "no upstream has answered since the start") == 0);
    CHECK(strcmp(st[0].feed, "one") == 0 && st[0].age == CTL_AGE_NONE && st[0].zones == 0 && st[0].up == 0 && st[0].nup == 2);
    FRAME(ctl_kca_put_link(f_, s->num, 1, 0, "no session"));
    UNTIL(repl_sub_status(st) == 1 && strcmp(st[0].why, "nothing comes from 'ns2': no session") == 0 && st[0].state == REPL_ST_NO_LIST && st[0].up == 2);
    FRAME(ctl_kca_put_link(f_, s->num, 0, 1, "in use"));
    UNTIL(repl_sub_status(st) == 1 && strcmp(st[0].why, "it is being fetched") == 0 && strcmp(st[0].upstream, "ns1") == 0);
    s->from = &U[0];
    has(&U[0], "a.test.", 5, 3, NULL);
    uz(&U[0], "lost.test.")->in = true;          /* (without data) */
    manifest(&U[0]);
    g_age = CTL_AGE_NONE;
    root(s);
    UNTIL(in_force(s) && served("a.test.", 5));
    UNTIL(repl_sub_status(st) == 1 && st[0].state == REPL_ST_BEHIND && strncmp(st[0].why, "it has come and is not confirmed yet", 36) == 0 && st[0].age == CTL_AGE_NONE);
    g_age = 0;
    fresh(s);
    const is_t a = zone_is(VIEW, "a.test."), l = zone_is(VIEW, "lost.test.");
    CHECK(a.none && a.expire == 86400 && time(NULL) - a.ok <= 5 && l.in && !l.data && l.source == ZONE_SRC_REPLICA);
    go(100);
    CHECK(D.done[0] == 4 && D.done[1] + D.done[2] + D.done[3] == 0 && D.zone_needs == 1 && s->states == 2);
    /* another version: the peer hears which one is held; the entry stays */
    uint8_t was[48];
    memcpy(was, uz(&U[0], "a.test.")->id, 48);
    has(&U[0], "a.test.", 6, 3, NULL);
    manifest(&U[0]);
    g_mode = HOLD;
    root(s);
    UNTIL(s->nwant == 1 && !s->token);           /* the bucket */
    g_mode = SERVE;
    while (!(s->nwant == 1 && s->want[0].object == CTL_KCA_ZONE)) CHECK((serve_one(s), frame(20000)) == 1);
    CHECK(memcmp(s->want[0].has, was, 48) == 0 && memcmp(s->want[0].id, uz(&U[0], "a.test.")->id, 48) == 0 && served("a.test.", 5));
    UNTIL(served("a.test.", 6));
    CHECK(zone_is(VIEW, "a.test.").id == a.id && logged("without a greater serial") == 0);
    CHECK(atomic_load(&t_ahead) == 2 && atomic_load(&t_not_ahead) == 0);      /* (who may transfer the zone by the new settings does not get the version before) */
    UNTIL(!ahead("a.test."));                    /* (it ends a moment after the version is served) */
    /* a lower serial is taken too, and said */
    has(&U[0], "a.test.", 2, 3, NULL);
    manifest(&U[0]);
    go(50);
    root(s);
    UNTIL(served("a.test.", 2) && logged("without a greater serial: the secondaries of this server do not see that: 1, for example a.test. (view '" VIEW "'), serial 2 after 6") == 1);
}

static bool many_are(bool half) {                /* all 600 zones are served; half: the odd ones alone, and m3 has another version */
    char n[40];
    for (int i = 0; i < 600; i++) {
        snprintf(n, sizeof(n), "m%d.many.test.", i);
        if (half ? zone_is(VIEW, n).in != (i % 2 == 1) || (i % 2 == 1 && !served(n, i == 3 ? 9 : 1)) : !served(n, 1)) return false;
    }
    return true;
}
static void many(void) {
    csub_t *const s = sub_named("one");
    char n[40];
    for (int i = 0; i < 600; i++) {
        snprintf(n, sizeof(n), "m%d.many.test.", i);
        has(&U[0], n, 1, (unsigned)i % 7, NULL);
    }
    manifest(&U[0]);
    root(s);
    UNTIL(in_force(s));
    UNTIL(many_are(false));                      /* (they come one after the other, in any order) */
    go(100);
    /* half of them go, some change, all in one manifest: nothing that is listed is touched */
    const uint64_t keep = zone_is(VIEW, "m1.many.test.").id;
    const unsigned needs = D.zone_needs;
    for (int i = 0; i < 600; i += 2) {
        snprintf(n, sizeof(n), "m%d.many.test.", i);
        has_not(&U[0], n);
    }
    has(&U[0], "m3.many.test.", 9, 1, NULL);
    manifest(&U[0]);
    root(s);
    UNTIL(in_force(s) && many_are(true) && logged("are not served any more: 300, for example") != 0);
    go(100);
    CHECK(many_are(true));
    CHECK(zone_is(VIEW, "m1.many.test.").id == keep && D.zone_needs == needs + 1 && served("a.test.", 2) && logged("are not served any more: 300, for example") == 1);
    for (int i = 1; i < 600; i += 2) {
        snprintf(n, sizeof(n), "m%d.many.test.", i);
        has_not(&U[0], n);
    }
    manifest(&U[0]);
    root(s);
    UNTIL(in_force(s) && !zone_is(VIEW, "m1.many.test.").in);
    /* and the last one: a whole list without any zone is as right as every other one */
    has_not(&U[0], "a.test.");
    has_not(&U[0], "lost.test.");
    manifest(&U[0]);
    root(s);
    UNTIL(in_force(s) && !zone_is(VIEW, "a.test.").in && !zone_is(VIEW, "lost.test.").in);
    CHECK(zone_is(VIEW, "own.test.").in);
    has(&U[0], "a.test.", 2, 3, NULL);
    uz(&U[0], "lost.test.")->in = true;
    manifest(&U[0]);
    root(s);
    UNTIL(in_force(s) && served("a.test.", 2) && zone_is(VIEW, "lost.test.").in);
}

/* The thread leaves half of a CPU to others, and more when queries come and there are few CPUs */
static double cpu_s(clockid_t c) {
    struct timespec t;
    CHECK(clock_gettime(c, &t) == 0);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}
static double at_work(uint32_t serial) {         /* its share of a CPU while six large zones come */
    csub_t *const s = sub_named("one");
    const uint64_t seed = t_seed;
    char n[40];
    for (int i = 0; i < 6; i++) {
        snprintf(n, sizeof(n), "big%d.test.", i);
        t_seed = (uint64_t)i;                    /* (all records but the SOA stay as they are) */
        has(&U[0], n, serial, 6000, NULL);
    }
    t_seed = seed;
    manifest(&U[0]);
    const double t0 = cpu_s(CLOCK_MONOTONIC), all = cpu_s(CLOCK_PROCESS_CPUTIME_ID), mine = cpu_s(CLOCK_THREAD_CPUTIME_ID);
    root(s);
    for (int i = 0; i < 6; i++) {
        snprintf(n, sizeof(n), "big%d.test.", i);
        UNTIL(served(n, serial));
    }
    return (cpu_s(CLOCK_PROCESS_CPUTIME_ID) - all - (cpu_s(CLOCK_THREAD_CPUTIME_ID) - mine)) / (cpu_s(CLOCK_MONOTONIC) - t0);
}
static void rests(void) {
    char n[40];
    const double one = at_work(1);
    atomic_store(&t_queries, true);
    const double eight = at_work(2);
    atomic_store(&t_queries, false);
    g_diff = DIFF;
    const unsigned diffs = g_diffs;
    const double by_diff = at_work(3);
    g_diff = NO_DIFF;
    printf("    (%.0f %% of a CPU at work, %.0f %% while queries come, %.0f %% with differences)\n", one * 100, eight * 100, by_diff * 100);
    CHECK(one < 0.75 && eight < 0.25 && by_diff < 0.75 && g_diffs == diffs + 6);
    for (int i = 0; i < 6; i++) {
        snprintf(n, sizeof(n), "big%d.test.", i);
        has_not(&U[0], n);
    }
    manifest(&U[0]);
    root(sub_named("one"));
    UNTIL(!zone_is(VIEW, "big0.test.").in);
}

/* Whatever goes wrong on the way: the version that is there stays, it is asked for again, and in the end it is right */
static void failures(void) {
    csub_t *const s = sub_named("one");
    static const struct { int mode; int done; } M[] = { { NOT_THERE, -1 }, { BREAK, -1 }, { WRONG_ID, CTL_KCA_WRONG }, { BAD_OCTETS, CTL_KCA_WRONG } };
    uint32_t serial = 10;
    for (size_t i = 0; i < sizeof(M) / sizeof(M[0]); i++) {
        for (int part = 0; part < 2; part++) {   /* the bucket, and the zone */
            const uint32_t is = zone_is(VIEW, "a.test.").serial;
            const unsigned needs = D.needs, done = M[i].done < 0 ? 0 : D.done[M[i].done];
            has(&U[0], "a.test.", ++serial, 50, NULL);
            manifest(&U[0]);
            g_only = part ? "a.test." : "";
            g_mode = M[i].mode;
            root(s);
            UNTIL(D.needs >= needs + 4u + (unsigned)part);      /* (again and again) */
            CHECK(served("a.test.", is) && (M[i].done < 0 || D.done[M[i].done] >= done + 2) && in_force(s) == (part == 1));
            g_mode = SERVE;
            g_only = NULL;
            UNTIL(in_force(s) && served("a.test.", serial));
            go(60);
        }
    }
    CHECK(logged("is not what its id says; it is asked for again") > 0);
    /* a root that is another one than it says, one that is none, one that is too long */
    uint8_t id[48];
    const unsigned states = s->states;
    static uint8_t big[KRM_ROOT_MAX + 10];
    for (int i = 0; i < 3; i++) {
        memcpy(id, U[0].id, 48);
        if (i == 0) id[0] ^= 1;
        if (i == 1) CHECK(krm_manifest_id((const uint8_t *)"none", 4, id));
        begin(s, NULL, CTL_KCA_ROOT, id);
        if (i == 0) data(s->token, U[0].root, U[0].root_len);
        if (i == 1) data(s->token, (const uint8_t *)"none", 4);
        if (i == 2) data(s->token, big, sizeof(big));
        end(s->token, CTL_KCA_OK);
        UNTIL(s->token == 0);
        CHECK(D.last == CTL_KCA_WRONG);
    }
    go(60);
    CHECK(s->states == states && served("a.test.", serial));
    /* a zone that is newer than the wanted one is taken; the manifest that names it follows */
    has(&U[0], "a.test.", ++serial, 5, NULL);
    manifest(&U[0]);
    g_only = "a.test.";
    g_mode = HOLD;
    root(s);
    UNTIL(in_force(s) && s->nwant == 1);
    has(&U[0], "a.test.", ++serial, 6, NULL);
    g_mode = SERVE;
    g_only = NULL;
    UNTIL(served("a.test.", serial));
    go(60);
    const unsigned needs = D.zone_needs;
    manifest(&U[0]);
    root(s);
    UNTIL(in_force(s));
    go(60);
    CHECK(D.zone_needs == needs && served("a.test.", serial));
    /* the version that is held already comes instead of the wanted one: it is of no use, and the zone is asked for again, but not at once */
    has(&U[0], "a.test.", ++serial, 5, NULL);
    manifest(&U[0]);
    g_only = "a.test.";
    g_mode = HOLD;
    root(s);
    UNTIL(in_force(s) && s->nwant == 1);
    const want_t held = s->want[0];
    const unsigned late = D.done[CTL_KCA_LATER];
    s->nwant = 0;
    begin(s, &held, CTL_KCA_ZONE, held.has);
    end(s->token, CTL_KCA_OK);
    UNTIL(!s->token && s->nwant == 1);
    CHECK(D.done[CTL_KCA_LATER] == late + 1 && s->want[0].need != held.need && served("a.test.", serial - 1));
    g_mode = SERVE;
    g_only = NULL;
    UNTIL(served("a.test.", serial));
    go(60);
    /* a newer root while a bucket of the last one is wanted: that bucket is of no use any more, and the need ends with 3 */
    has(&U[0], "b.test.", 1, 1, NULL);
    manifest(&U[0]);
    static up_t old;
    old = U[0];
    for (unsigned k = 0; k < KRM_BUCKETS; k++) old.bucket[k] = (buf_t){ 0 }, (void)buf_sink(&old.bucket[k], U[0].bucket[k].p, U[0].bucket[k].n);
    g_mode = HOLD;
    root(s);
    UNTIL(s->nwant == 1 && !s->token);
    has(&U[0], "b.test.", 2, 1, NULL);
    manifest(&U[0]);
    root(s);
    UNTIL(!s->token);
    const unsigned later = D.done[CTL_KCA_LATER];
    s->from = &old;
    g_mode = SERVE;
    CHECK(serve_one(s));
    UNTIL(!s->token);
    CHECK(D.done[CTL_KCA_LATER] == later + 1);
    s->from = &U[0];
    UNTIL(in_force(s) && served("b.test.", 2));
    for (unsigned k = 0; k < KRM_BUCKETS; k++) free(old.bucket[k].p);
    memset(&old, 0, sizeof(old));
}

/* A rule of this server refuses a zone: it is not asked for again before the zone or the configuration is another one */
static void rules(void) {
    csub_t *s = sub_named("one");
    conf("options { max-records 20; remote-control { listen-on { 192.0.2.1; }; user \"p3\"; tx-user \"p4\"; }; };\nreplicate \"one\" { " UP " };\nzone \"own.test\" { type master; };");
    UNTIL(D.lists == 2);                         /* (the upstreams are others) */
    s = sub_named("one");
    CHECK(s->num == 1 && s->nup == 1);
    const uint32_t is = zone_is(VIEW, "a.test.").serial;
    has(&U[0], "a.test.", 100, 30, NULL);
    manifest(&U[0]);
    root(s);
    UNTIL(in_force(s) && D.done[CTL_KCA_REFUSED] == 1);
    const unsigned needs = D.needs;
    go(300);
    CHECK(D.needs == needs && served("a.test.", is) && logged("are refused by a rule of this server") == 1);
    conf(RC "replicate \"one\" { " UP " };\nzone \"own.test\" { type master; };");
    UNTIL(served("a.test.", 100));
    /* the settings: allow-transfer of the feed, and that of the statement before it */
    has(&U[0], "a.test.", 101, 1, "allow-transfer { 192.0.2.0/24; };\n");
    manifest(&U[0]);
    root(s);
    UNTIL(served("a.test.", 101));
    CHECK(!zone_is(VIEW, "a.test.").none);
    has(&U[0], "a.test.", 102, 1, NULL);
    manifest(&U[0]);
    go(50);
    root(s);
    UNTIL(served("a.test.", 102));
    CHECK(zone_is(VIEW, "a.test.").none);
}

/* A zone that no server may have, whoever brings it: it is refused as the configuration refuses one, and not asked for again.  (No upstream can be made to give one here, so an octet of its stream is changed) */
static void bad_zone(void) {
    static const struct { const char *extra, *good; size_t len; unsigned at; uint8_t to; const char *said; } B[] = {
        { "@ TYPE51 \\# 7 0100000702abcd\n", "\1\0\0\7\2\xab\xcd", 7, 0, 2, "no NSEC3PARAM at 'a.test.' has a supported hash algorithm" },      /* a hash algorithm that is not defined */
        { "$LOCATION-TAG xy 10.0.0.0/8\n$LOCATION-TAG xz 192.0.2.0/24\n$LOCATION xz\ngo CNAME ns1\n$LOCATION xy\ngo A 192.0.2.8\n$LOCATION none\n", "xz", 2, 1, 'y',      /* the two are for the same clients now */
          "CNAME and other data: 'go.a.test.' has a CNAME and a record of type A " },
    };
    csub_t *const s = sub_named("one");
    for (uint32_t k = 0; k < 2; k++) {
        g_extra = B[k].extra;
        uz_t *const z = has(&U[0], "a.test.", 103 + 2 * k, 1, NULL);
        g_extra = "";
        uint8_t *at = NULL;                      /* the last one: that of the record */
        for (uint8_t *p = z->s.p; (p = memmem(p, z->s.n - (size_t)(p - z->s.p), B[k].good, B[k].len)); p++) at = p;
        CHECK(at);
        at[B[k].at] = B[k].to;
        EVP_MD_CTX *const c = EVP_MD_CTX_new();
        CHECK(c && EVP_DigestInit_ex(c, EVP_sha384(), NULL) == 1 && EVP_DigestUpdate(c, "KRS1 content", 12) == 1 && EVP_DigestUpdate(c, z->s.p, z->s.n) == 1 && EVP_DigestFinal_ex(c, z->id, NULL) == 1);
        EVP_MD_CTX_free(c);
        manifest(&U[0]);
        const unsigned refused = D.done[CTL_KCA_REFUSED], later = D.done[CTL_KCA_LATER];
        root(s);
        UNTIL(in_force(s) && logged(B[k].said) == 1);
        go(300);
        CHECK(D.done[CTL_KCA_REFUSED] == refused + 1 && D.done[CTL_KCA_LATER] == later && served("a.test.", 102 + 2 * k));
        has(&U[0], "a.test.", 104 + 2 * k, 1, NULL);
        manifest(&U[0]);
        root(s);
        UNTIL(served("a.test.", 104 + 2 * k));
    }
}

static unsigned replicas(const char *view) {     /* that are served */
    unsigned n = 0;
    zdir_iter_t it;
    zone_db_snapshot_t *const snap = acquire_retained_zone_snapshot();
    zdir_iter_init(&it, snapshot_find_view(snap, view));
    for (zdir_elem_t *el; (el = zdir_iter_next(&it));) n += zdir_entry(el) && zdir_entry(el)->source == ZONE_SRC_REPLICA;
    release_zone_snapshot(snap);
    return n;
}
/* A name that has more characters than the name of a zone can have here, when it is written out: it is said once, and there is no zone of it, nor one of a part of it */
static size_t odd(char *n, int octets) {
    n[0] = '\0';
    for (int i = 0; i < octets; i++) strcat(n, "\\001");
    return strlen(strcat(n, ".\\001."));
}
static void long_name(void) {
    csub_t *const s = sub_named("one");
    char n[300], ok[300];
    CHECK(odd(n, 63) == 258 && odd(ok, 62) == 254);
    const unsigned were = replicas(VIEW);
    for (int i = 0; i < 2; i++) {
        uz(&U[0], n)->in = true;
        has(&U[0], "a.test.", 110 + (uint32_t)i, 1, NULL);
        manifest(&U[0]);
        root(s);
        UNTIL(in_force(s) && served("a.test.", 110 + (uint32_t)i));
        go(60);
        CHECK(replicas(VIEW) == were && logged("the name has more than 255 characters when it is written out") == 1);
    }
    has_not(&U[0], n);
    uz(&U[0], ok)->in = true;                    /* one that fits is a zone as any other */
    manifest(&U[0]);
    root(s);
    UNTIL(in_force(s) && zone_is(VIEW, ok).in);
    CHECK(replicas(VIEW) == were + 1);
    has_not(&U[0], ok);
    manifest(&U[0]);
    go(50);
    root(s);
    UNTIL(in_force(s) && replicas(VIEW) == were);
}

/* What has changed in the manifest in force makes the next one, without a root or a bucket */
static uint8_t g_ch[70000];
static size_t g_nch;
static void ch(const uz_t *z, uint8_t state) { g_nch += change_put(g_ch + g_nch, z, state); }
static void ch_from(const up_t *u) { memcpy(g_ch, u->id, g_nch = 48); }
static void ch_send(csub_t *s, const uint8_t *id) {
    while (s->token) CHECK(frame(20000) == 1);
    begin(s, NULL, CTL_KCA_CHANGES, id);
    data(s->token, g_ch, g_nch);
    end(s->token, CTL_KCA_OK);
    UNTIL(!s->token);
}
static void changes(void) {
    csub_t *const s = sub_named("one");
    has(&U[0], "ch1.test.", 1, 1, NULL);
    has(&U[0], "ch2.test.", 1, 1, NULL);
    manifest(&U[0]);
    root(s);
    UNTIL(served("ch1.test.", 1) && served("ch2.test.", 1) && in_force(s));
    go(60);
    /* a new version, a zone that goes, one that comes (a name twice: the last word counts), and one without data */
    const unsigned needs = D.needs, zones = D.zone_needs;
    ch_from(&U[0]);
    ch(has(&U[0], "ch3.test.", 7, 1, NULL), 1);
    ch(has(&U[0], "ch1.test.", 2, 1, NULL), 0);
    ch(uz(&U[0], "ch3.test."), 0);
    ch(uz(&U[0], "ch2.test."), 2);
    has_not(&U[0], "ch2.test.");
    ch(uz(&U[0], "ch4.test."), 1);
    uz(&U[0], "ch4.test.")->in = true;
    manifest(&U[0]);
    ch_send(s, U[0].id);
    CHECK(D.last == CTL_KCA_TAKEN);
    UNTIL(in_force(s) && served("ch1.test.", 2) && served("ch3.test.", 7) && !zone_is(VIEW, "ch2.test.").in && zone_is(VIEW, "ch4.test.").in);
    go(60);
    CHECK(D.zone_needs == zones + 2 && D.needs == needs + 2 && served("a.test.", zone_is(VIEW, "a.test.").serial));
    /* another start than the manifest in force, or more than can be made new: not now, and nothing is said against the upstream; another id at the end, octets that are none, too many: wrong */
    const unsigned wrong = logged("is not what its id says");
    uint8_t was[48];
    memcpy(was, U[0].id, 48);
    ch_from(&U[0]);
    ch(has(&U[0], "ch1.test.", 3, 1, NULL), 0);
    manifest(&U[0]);
    g_ch[3] ^= 1;
    ch_send(s, U[0].id);
    CHECK(D.last == CTL_KCA_LATER);
    g_ch[3] ^= 1;
    atomic_store(&t_most, 2);
    ch_send(s, U[0].id);
    CHECK(D.last == CTL_KCA_LATER);
    atomic_store(&t_most, 1000000);
    go(60);
    CHECK(logged("is not what its id says") == wrong);
    static const size_t CUT[] = { 47, 0, 1 };
    for (int i = 0; i < 6; i++) {
        const size_t n = g_nch;
        uint8_t id[48];
        memcpy(id, U[0].id, 48);
        if (i < 2) g_nch = CUT[i];
        if (i == 2) g_nch = n - 1;
        if (i == 3) g_ch[n - 1] ^= 1;            /* the content id of a zone */
        if (i == 4) id[7] ^= 1;
        if (i == 5) g_nch = 48 + 65536 + 1;
        ch_send(s, id);
        CHECK(D.last == CTL_KCA_WRONG);
        if (i == 3) g_ch[n - 1] ^= 1;
        g_nch = n;
    }
    UNTIL(logged("is not what its id says") > wrong);
    CHECK(memcmp(s->state, was, 48) == 0 && served("ch1.test.", 2));
    /* no memory, at every allocation of the thread; then it is taken, also in place of a root whose buckets are on their way */
    for (int i = 1; i < 6; i++) {
        repl_test_fail_alloc = i;
        ch_send(s, U[0].id);
        repl_test_fail_alloc = 0;
        CHECK(D.last == CTL_KCA_LATER && memcmp(s->state, was, 48) == 0);
    }
    static up_t other;                           /* (a manifest that never becomes whole) */
    other = U[0];
    for (unsigned k = 0; k < KRM_BUCKETS; k++) other.bucket[k] = (buf_t){ 0 };
    has(&other, "never.test.", 1, 1, NULL);
    manifest(&other);
    s->from = &other;
    g_mode = HOLD;
    root(s);
    UNTIL(s->nwant > 0 && !s->token);
    s->from = &U[0];
    ch_send(s, U[0].id);
    CHECK(D.last == CTL_KCA_TAKEN);
    UNTIL(in_force(s));
    CHECK(!zone_is(VIEW, "never.test.").in);
    g_mode = SERVE;
    UNTIL(served("ch1.test.", 3));
    free(uz(&other, "never.test.")->s.p);
    for (unsigned k = 0; k < KRM_BUCKETS; k++) free(other.bucket[k].p);
    /* every zone goes, the last one too; and then one comes to a list without any */
    ch_from(&U[0]);
    bool in[ZONES];
    for (int i = 0; i < U[0].n; i++) {
        in[i] = U[0].z[i].in;
        if (in[i]) ch(&U[0].z[i], 2);
        U[0].z[i].in = false;
    }
    manifest(&U[0]);
    CHECK(U[0].root_len == 132);
    ch_send(s, U[0].id);
    UNTIL(in_force(s) && replicas(VIEW) == 0);
    ch_from(&U[0]);
    for (int i = 0; i < U[0].n; i++) if ((U[0].z[i].in = in[i])) ch(&U[0].z[i], U[0].z[i].there ? 0 : 1);
    manifest(&U[0]);
    ch_send(s, U[0].id);
    CHECK(D.last == CTL_KCA_TAKEN);
    UNTIL(in_force(s) && served("ch1.test.", 3));
    go(200);
}

/* The most zones that the server takes: a list that leads above that is not used, and costs no more memory than there is room for; what is in force goes on in every view, and a name that found no room
 * comes when there is some */
static void zone_file(void) {                    /* a zone for a zone { } that is held over */
    const char *const text = "$TTL 300\n@ IN SOA ns h 77 3600 600 86400 60\n@ IN NS ns\nns IN A 192.0.2.9\n";
    t_template(t_file, sizeof(t_file), "repl_sub_zone");
    const int fd = mkstemp(t_file);
    CHECK(fd >= 0 && write(fd, text, strlen(text)) == (ssize_t)strlen(text) && close(fd) == 0);
}
static void no_room(void) {
    char n[40];
    for (int u = 0; u < 2; u++) for (int i = 0; i < U[u].n; i++) U[u].z[i].in = false;
    zone_file();
    #define IN "view \"in\" { match-clients { 192.0.2.0/24; }; replicate \"one\" { " UP " }; %s };\n"
    #define OUT "view \"out\" { match-clients { any; }; replicate \"two\" { " UP " }; %s };\n"
    char held[300];
    snprintf(held, sizeof(held), "zone \"h.test\" { type master; file \"%s\"; };", t_file);
    conf(RC IN OUT, "zone \"taken.test\" { type master; };", held);
    UNTIL(D.nsub == 2 && sub_named("one") && sub_named("two"));
    csub_t *s = sub_named("one"), *t = sub_named("two");
    s->from = &U[0];
    t->from = &U[1];
    has(&U[0], "r1.test.", 1, 1, NULL);
    has(&U[0], "taken.test.", 2, 1, NULL);
    has(&U[1], "r2.test.", 1, 1, NULL);
    manifest(&U[0]);
    manifest(&U[1]);
    root(s);
    root(t);
    UNTIL(zone_is("in", "r1.test.").data && zone_is("out", "r2.test.").data && in_force(s) && in_force(t));
    go(60);
    CHECK(replicas("in") == 1 && replicas("out") == 1);
    /* the configuration lets two names go: h.test is held over, and with that there is no room for taken.test in the first view.  The second view has its turn all the same: its feed has spoken, so h.test goes, and then
     * there is room */
    atomic_store(&t_most, 3);
    conf(RC IN OUT, "", "");
    go(300);
    CHECK(zone_is("out", "h.test.").data && !zone_is("in", "taken.test.").in && replicas("out") == 2);
    static repl_status_t st[REPL_STATUS_MAX];
    UNTIL(repl_sub_status(st) == 2 && strcmp(st[0].view, "in") == 0 && st[0].missing == 1 && st[0].state == REPL_ST_BEHIND && strncmp(st[0].why, "1 of its zones have no room", 27) == 0);
    fresh(sub_named("two"));
    UNTIL(!zone_is("out", "h.test.").in);
    UNTIL(zone_is("in", "taken.test.").serial == 2);
    UNTIL(repl_sub_status(st) == 2 && st[0].missing == 0 && st[0].state == REPL_ST_OK);
    /* a list that is longer than allowed by itself, and one that is so with the zones of the other view; its other zones do not go then, and no more than there is room for is made */
    atomic_store(&t_most, 100);
    for (int part = 0; part < 2; part++) {
        for (int i = 0; i < 300; i++) {
            snprintf(n, sizeof(n), "%d.room.test.", i);
            uz(&U[1], n)->in = part ? i < 99 : true;
        }
        has_not(&U[1], "r2.test.");
        manifest(&U[1]);
        const unsigned said = logged("stay as they are, because the server would have more than"), made = atomic_load(&t_callocs);
        t = sub_named("two");
        root(t);
        UNTIL(logged("stay as they are, because the server would have more than") > said);
        go(100);
        CHECK(!in_force(t) && zone_is("out", "r2.test.").data && replicas("in") == 2 && replicas("out") == 1 && atomic_load(&t_callocs) - made < 110);
    }
    atomic_store(&t_most, 1000);
    root(t);
    UNTIL(in_force(t) && replicas("out") == 99 && !zone_is("out", "r2.test.").in);
    for (int i = 0; i < 300; i++) snprintf(n, sizeof(n), "%d.room.test.", i), has_not(&U[1], n);
    manifest(&U[1]);
    go(50);
    root(t);
    UNTIL(in_force(t) && replicas("out") == 0);
    /* two feeds that have the same zones, and more together than the server takes: that is allowed, and lists that change do not stay away.  Both change at once: there is no room for both lists under way, so one waits for
     * the other */
    const unsigned lists = D.lists;
    conf(RC "replicate \"one\" { " UP " };\nreplicate \"two\" { " UP " };\n");
    UNTIL(D.lists > lists);
    s = sub_named("one");
    t = sub_named("two");
    s->from = &U[0];
    t->from = &U[1];
    atomic_store(&t_most, 100);
    for (int u = 0; u < 2; u++) for (int i = 0; i < U[u].n; i++) U[u].z[i].in = false;
    for (uint32_t v = 1; v <= 4; v++) {
        for (int i = 0; i < 90; i++) {
            snprintf(n, sizeof(n), "%d.over.test.", i);
            has(&U[0], n, v, 1, NULL);
            if (i < 60) has(&U[1], n, v, 1, NULL);
        }
        manifest(&U[0]);
        manifest(&U[1]);
        root(s);
        if (v == 3) {                            /* the one that began first stops in the middle of its list: the other one does not wait for it for ever */
            for (int gave = 0; gave < 65;) (void)frame(5), gave += serve_one(s);      /* (of about 86 buckets) */
            while (s->token) CHECK(frame(20000) == 1);
            s->from = NULL;
        }
        root(t);
        const int64_t until = dns_mono_ms() + 20000;
        unsigned ss = s->states, ts = t->states;
        while (!((v == 3 || in_force(s)) && in_force(t)) && dns_mono_ms() < until) {
            go(20);
            if (ss != s->states && s->from && !in_force(s) && !s->token) ss = s->states, root(s);
            if (ts != t->states && !in_force(t) && !t->token) ts = t->states, root(t);
        }
        CHECK(in_force(t) && (v == 3 || (in_force(s) && replicas(VIEW) == 90)));
        if (v == 3) s->from = &U[0];
        else UNTIL(served("0.over.test.", v) && served("89.over.test.", v));
    }
    atomic_store(&t_most, 1000000);
    unlink(t_file);
}

/* Reloads one after the other, some of them so fast that the thread sees only what several have made of it, in which feeds, a zone { } of a name of theirs and a zone of the database come and go.  In the end the
 * configuration has both feeds and nothing else: then every zone is that of its feed */
static void db_zone_at(const char *name, uint32_t serial, bool alone);
static void db_gone(const char *name);
static void random_reloads(void) {
    static const char *const Z[] = { "a.test", "both.test", "d.test" };
    zone_file();
    for (int u = 0; u < 2; u++) for (int i = 0; i < U[u].n; i++) U[u].z[i].in = false;
    hello();
    has(&U[0], "a.test.", 5, 2, NULL);
    has(&U[0], "c.test.", 6, 2, NULL);
    has(&U[0], "both.test.", 7, 2, NULL);
    has(&U[1], "d.test.", 8, 2, NULL);
    has(&U[1], "both.test.", 9, 2, NULL);
    manifest(&U[0]);
    manifest(&U[1]);
    const uint64_t was = t_seed;
    for (int r = 0; r < 120; r++) {
        if (r == 60) {
            t_seed = (uint64_t)time(NULL) * 1000003u + (uint64_t)getpid();
            printf("    seed %llu\n", (unsigned long long)t_seed);
            fflush(stdout);
        }
        char hist[600] = "";
        const unsigned k = 1 + (unsigned)(t_rand() % 4);
        bool db = false;
        for (unsigned i = 0; i <= k; i++) {
            char c[2000];
            const bool last = i == k;
            const unsigned f = last ? 3 : (unsigned)(t_rand() % 4), z = last ? 9 : (unsigned)(t_rand() % 5);
            const bool turned = t_rand() % 2;
            size_t l = (size_t)snprintf(c, sizeof(c), RC);
            if (turned && (f & 2)) l += (size_t)snprintf(c + l, sizeof(c) - l, "replicate \"two\" { " UP " };\n");
            if (f & 1) l += (size_t)snprintf(c + l, sizeof(c) - l, "replicate \"one\" { " UP " };\n");
            if (!turned && (f & 2)) l += (size_t)snprintf(c + l, sizeof(c) - l, "replicate \"two\" { " UP " };\n");
            if (z < 3) (void)snprintf(c + l, sizeof(c) - l, "zone \"%s\" { type master; file \"%s\"; };\n", Z[z], t_file);
            snprintf(hist + strlen(hist), sizeof(hist) - strlen(hist), " [feeds %u, zone %s]", f, z < 3 ? Z[z] : "-");
            if (t_rand() % 3 == 0 || last) conf("%s", c);
            else reload("%s", c);
            if (!last && t_rand() % 4 == 0) {
                if (db) db_gone("a.test.");
                else db_zone_at("a.test.", 70, false);
                db = !db;
                snprintf(hist + strlen(hist), sizeof(hist) - strlen(hist), " db %d", db);
            }
            if (t_rand() % 4 == 0) usleep((useconds_t)(t_rand() % 50000));
        }
        if (db) db_gone("a.test.");
        #define RIGHT (served("a.test.", 5) && served("c.test.", 6) && served("d.test.", 8) && (served("both.test.", 7) || served("both.test.", 9)))
        int64_t said = 0;
        for (const int64_t end = dns_mono_ms() + 20000; !RIGHT && dns_mono_ms() < end;) {
            (void)frame(1);
            for (unsigned i = 0; i < D.nsub; i++) {
                csub_t *const s = &D.s[i];
                if (!s->from) s->from = strcmp(s->feed, "one") == 0 ? &U[0] : &U[1];
                (void)serve_one(s);
                if (in_force(s) || !s->states || s->token || dns_mono_ms() - said < 100) continue;
                root(s);
                said = dns_mono_ms();
            }
        }
        if (!RIGHT) printf("  round %d:%s\n", r, hist), state_print();
        CHECK(RIGHT);
        /* what the thread takes for the content of a zone is that */
        for (unsigned i = 0; i < D.nsub; i++) if (in_force(&D.s[i]) && !D.s[i].token) fresh(&D.s[i]);
        go(30);
        CHECK(RIGHT);
    }
    t_seed = was;
    unlink(t_file);
}

/* What is served for a zone has this content id */
static bool content_is(const char *zone, const uint8_t *id) {
    zone_ext_shared_t *sh;
    krs_image_opts_t o = { .apex = zone };
    const char *why;
    uint8_t is[48];
    rcu_aux_read_lock();
    zone_db_entry_t *const e = snapshot_get_zone_in_view(acquire_zone_snapshot(), VIEW, zone);
    xfr_entry_hold(e);
    rcu_aux_read_unlock();
    zone_version_t *const v = version_pin(e, &sh);
    const bool same = v && sh && xfr_rx_key_split(sh->key, sh->key_len, &o.settings, &o.settings_len) == 1 && krs_image_id(v->image, &o, is, NULL, &why) == KRS_OK && memcmp(is, id, 48) == 0;
    version_unpin(v, sh);
    xfr_entry_release(e);
    return same;
}
/* Who holds the version that is served */
static int refs_of(const char *zone) {
    rcu_aux_read_lock();
    const zone_version_t *const v = atomic_load(&snapshot_get_zone_in_view(acquire_zone_snapshot(), VIEW, zone)->rcu.active);
    const int n = v ? (int)atomic_load(&v->xfr_refs) : -1;
    rcu_aux_read_unlock();
    return n;
}
/* A new version of a.test, and its need waits; its place in the needs is 0 */
static uint32_t g_a = 200;
static void a_wanted(csub_t *s, unsigned records) {
    const uint64_t seed = t_seed;
    t_seed = 7;                                  /* (the records that both versions have are the same) */
    has(&U[0], "a.test.", ++g_a, records, NULL);
    t_seed = seed;
    manifest(&U[0]);
    g_only = "a.test.";
    g_mode = HOLD;
    root(s);
    UNTIL(in_force(s) && s->nwant == 1 && !s->token);
    g_mode = SERVE;
    g_only = NULL;
}
/* A zone that comes as a difference from the version that is held (KRD1).  Whatever is wrong with it: the version that is there stays, and the whole zone comes for the next need, which names none */
static void differences(void) {
    csub_t *s = sub_named("one");
    const uint64_t seed = t_seed;
    uint8_t was[48];
    has(&U[0], "a.test.", ++g_a, 40, NULL);
    manifest(&U[0]);
    root(s);
    UNTIL(served("a.test.", g_a));
    g_diff = DIFF;
    /* other records, more, fewer, none; other settings; and all of it at once */
    for (int i = 0; i < 30; i++) {
        t_seed = i % 4 ? 7 : (uint64_t)i;       /* (the first ones are those of the version before last) */
        uz_t *const z = has(&U[0], "a.test.", ++g_a, i % 5 ? 30 + (unsigned)i : 0, i % 4 == 1 ? "allow-transfer { 192.0.2.0/24; };\n" : NULL);
        t_seed = seed + (uint64_t)i;
        z->there = true;
        manifest(&U[0]);
        root(s);
        UNTIL(served("a.test.", g_a) && in_force(s) && !s->token);
        CHECK(content_is("a.test.", z->id));
    }
    printf("    (%u differences)\n", g_diffs);
    CHECK(g_diffs > 12);
    /* something is wrong with it */
    static const struct { int diff; int done; } M[] = { { DIFF_FROM, CTL_KCA_MISFIT }, { DIFF_TO, CTL_KCA_WRONG }, { DIFF_CUT, CTL_KCA_WRONG }, { DIFF_NOTHING, CTL_KCA_WRONG }, { DIFF_LONG, CTL_KCA_REFUSED } };
    for (size_t i = 0; i < sizeof(M) / sizeof(M[0]) + 40; i++) {
        const bool one = i < sizeof(M) / sizeof(M[0]);
        const unsigned all = D.done[CTL_KCA_WRONG] + D.done[CTL_KCA_MISFIT] + D.done[CTL_KCA_REFUSED] + D.done[CTL_KCA_LATER];
        g_diff = NO_DIFF;
        a_wanted(s, 20);
        CHECK(!ctl_is_zero(s->want[0].has, 48) && content_is("a.test.", s->want[0].has));
        memcpy(was, s->want[0].has, 48);
        g_diff = one ? M[i].diff : DIFF_OCTET;
        const unsigned done = one ? D.done[M[i].done] : 0;
        CHECK(serve_one(s));
        g_mode = HOLD;                           /* (what is needed next) */
        UNTIL(!s->token && s->nwant == 1);
        g_mode = SERVE;
        CHECK(!one || D.done[M[i].done] == done + 1);
        CHECK(D.done[CTL_KCA_WRONG] + D.done[CTL_KCA_MISFIT] + D.done[CTL_KCA_REFUSED] + D.done[CTL_KCA_LATER] == all + 1);
        CHECK(content_is("a.test.", was) && ctl_is_zero(s->want[0].has, 48) && memcmp(s->want[0].id, uz(&U[0], "a.test.")->id, 48) == 0);
        UNTIL(refs_of("a.test.") == 0);          /* (nobody has forgotten to let go of it) */
        const unsigned diffs = g_diffs;
        UNTIL(served("a.test.", g_a));
        CHECK(g_diffs == diffs && content_is("a.test.", uz(&U[0], "a.test.")->id));
    }
    CHECK(logged("its difference leads to another version than it was given with") > 0);
    /* a difference for a need that has named no version */
    g_diff = DIFF_FROM;
    a_wanted(s, 40);
    memcpy(was, s->want[0].has, 48);
    CHECK(serve_one(s));
    g_mode = HOLD;
    UNTIL(!s->token && s->nwant == 1 && ctl_is_zero(s->want[0].has, 48));
    g_mode = SERVE;
    memcpy(s->want[0].has, was, 48);
    g_diff = DIFF;
    unsigned wrong = D.done[CTL_KCA_WRONG];
    CHECK(serve_one(s));
    UNTIL(!s->token);
    CHECK(D.done[CTL_KCA_WRONG] == wrong + 1);
    UNTIL(served("a.test.", g_a));
    g_diff = DIFF;
    /* a rule of this server refuses what comes out */
    conf("options { max-zone-records 20; remote-control { listen-on { 192.0.2.1; }; user \"p3\"; tx-user \"p4\"; }; };\nreplicate \"one\" { " UP " };\nzone \"own.test\" { type master; };");
    go(60);
    s = sub_named("one");
    const unsigned refused = D.done[CTL_KCA_REFUSED], before = g_diffs;
    a_wanted(s, 40);
    wrong = D.done[CTL_KCA_WRONG];
    CHECK(serve_one(s));
    UNTIL(D.done[CTL_KCA_REFUSED] == refused + 1);
    CHECK(g_diffs == before + 1 && D.done[CTL_KCA_WRONG] == wrong);
    UNTIL(refs_of("a.test.") == 0);
    unsigned needs = D.needs;
    go(200);
    CHECK(D.needs == needs && served("a.test.", g_a - 1));
    conf(RC "replicate \"one\" { " UP " };\nzone \"own.test\" { type master; };");
    UNTIL(served("a.test.", g_a));
    /* no memory, wherever */
    int n = 0;
    for (bool all = false; !all; ) {
        a_wanted(s, 40);
        const unsigned diffs = g_diffs, later = D.done[CTL_KCA_LATER];
        atomic_store(&t_krs_fail, ++n);
        CHECK(serve_one(s) && g_diffs == diffs + 1);
        UNTIL(!s->token);
        all = krs_test_fail_alloc > 0;
        krs_test_fail_alloc = 0;
        CHECK(D.done[CTL_KCA_LATER] == later + !all && (all || served("a.test.", g_a - 1)));
        UNTIL(served("a.test.", g_a));
        CHECK(content_is("a.test.", uz(&U[0], "a.test.")->id));
    }
    printf("    (%d allocations)\n", n - 1);
    CHECK(n > 5);
    /* the zone goes to the configuration while the difference is on its way, and comes back without the version that it starts from */
    a_wanted(s, 40);
    const want_t w = s->want[0];
    static buf_t d;
    CHECK(diff_for(&w, &d));
    s->nwant = 0;
    g_zone.kind = CTL_KCA_KRD1;
    begin(s, &w, CTL_KCA_ZONE, w.id);
    g_zone.kind = CTL_KCA_WHOLE;
    const uint64_t token = s->token;
    data(token, d.p, d.n);
    conf(RC "replicate \"one\" { " UP " };\nzone \"a.test\" { type master; };");
    UNTIL(zone_is(VIEW, "a.test.").source == ZONE_SRC_CONFIG);
    go(100);
    const unsigned later = D.done[CTL_KCA_LATER], misfit = D.done[CTL_KCA_MISFIT];
    s = sub_named("one");
    CHECK(s->token == token);
    end(token, CTL_KCA_OK);
    UNTIL(!s->token);
    CHECK(D.done[CTL_KCA_LATER] == later + 1 && D.done[CTL_KCA_MISFIT] == misfit && zone_is(VIEW, "a.test.").source == ZONE_SRC_CONFIG);
    conf(RC "replicate \"one\" { " UP " };\nzone \"own.test\" { type master; };");
    UNTIL(served("a.test.", g_a));
    CHECK(content_is("a.test.", uz(&U[0], "a.test.")->id));
    g_diff = NO_DIFF;
    go(60);
}

/* The clock of the wall was set, and the thread has not looked yet: a zone that would be over by that clock is not, when it was confirmed so short a time ago */
static void clock_set(void) {
    zone_db_entry_t *const e = create_new_zone_entry("clock.test.", VIEW);
    const time_t now = time(NULL);
    CHECK(e);
    atomic_store(&e->last_successful_transfer, now - 5 * 86400);
    atomic_store(&e->expire, 86400);
    atomic_store(&zone_x(e)->replica_confirmed, dns_mono_ms() - 3600000);
    CHECK(zone_expire_deadline(e) < now);        /* (one that is no zone of a feed goes by the clock of the wall) */
    e->source = ZONE_SRC_REPLICA;
    CHECK(zone_expire_deadline(e) >= now + 86400 - 3600 - 2 && zone_expire_deadline(e) <= now + 86400);
    atomic_store(&zone_x(e)->replica_confirmed, dns_mono_ms() - 2 * 86400000LL);
    CHECK(zone_expire_deadline(e) < now);
    atomic_store(&zone_x(e)->replica_confirmed, CTL_WHEN_NEVER);
    CHECK(zone_expire_deadline(e) < now);
    atomic_store(&zone_x(e)->replica_confirmed, 0);
    CHECK(zone_expire_deadline(e) < now);
    free_zone_db_entry(e);
}

/* The time of the zones: FRESH moves that of the versions that the manifest names, and of no other */
static void set_ok(const char *zone, time_t t) {
    rcu_aux_read_lock();
    atomic_store(&snapshot_get_zone_in_view(acquire_zone_snapshot(), VIEW, zone)->last_successful_transfer, t);
    rcu_aux_read_unlock();
}
static bool expired(const char *zone) {
    rcu_aux_read_lock();
    const time_t end = zone_expire_deadline(snapshot_get_zone_in_view(acquire_zone_snapshot(), VIEW, zone));
    rcu_aux_read_unlock();
    return end > 0 && t_time() > end;
}
static void times(void) {
    csub_t *const s = sub_named("one");
    has(&U[0], "c.test.", 1, 1, NULL);
    manifest(&U[0]);
    root(s);
    UNTIL(served("c.test.", 1));
    has(&U[0], "c.test.", 2, 1, NULL);           /* the upstream has it, and it does not come */
    manifest(&U[0]);
    g_mode = NOT_THERE;
    g_only = "c.test.";
    root(s);
    UNTIL(in_force(s));
    go(60);
    set_ok("a.test.", 1000);
    set_ok("c.test.", 1000);
    uint8_t other[48] = { 1 };
    FRAME(ctl_kca_put_fresh(f_, s->num, other, 0));
    go(100);
    CHECK(zone_is(VIEW, "a.test.").ok == 1000);
    fresh(s);
    UNTIL(zone_is(VIEW, "a.test.").ok > 1000);
    go(60);
    CHECK(zone_is(VIEW, "c.test.").ok == 1000);
    g_mode = SERVE;
    g_only = NULL;
    UNTIL(served("c.test.", 2) && zone_is(VIEW, "c.test.").ok > 1000);
    /* what karidns-ctrl says of the upstreams: each change once in the log, and for karictl zonestatus */
    FRAME(ctl_kca_put_link(f_, s->num, 0, 1, "in use"));
    UNTIL(logged("have an upstream in use: 1, for example 'one' (view '" VIEW "'): 'ns1'") == 1);
    FRAME(ctl_kca_put_link(f_, s->num, 0, 1, "in use, still"));
    FRAME(ctl_kca_put_link(f_, s->num, 3, 1, "one that there is not any more"));
    FRAME(ctl_kca_put_link(f_, s->num, 0, 0, "it is out"));
    UNTIL(logged("nothing comes from upstreams of feeds of other servers; the zones stay until they expire: 1, for example 'ns1' of feed 'one' (view '" VIEW "'): it is out") == 1 && logged("have an upstream in use") == 1);
    char b[400];
    rcu_aux_read_lock();
    const zone_db_entry_t *const e = snapshot_get_zone_in_view(acquire_zone_snapshot(), VIEW, "c.test.");
    CHECK(e && repl_sub_zonestatus(e, b, sizeof(b)) == strlen(b) && strcmp(b, "Feed: 'one', nothing comes from upstream 'ns1' now: it is out\n") == 0 && repl_sub_zonestatus(e, b, 10) == 9);
    rcu_aux_read_unlock();
    FRAME(ctl_kca_put_link(f_, s->num, 0, 1, "ns0 is left alone until 2027-01-01 00:00:00 UTC: busy"));
    UNTIL(logged("have an upstream in use: 1, for example 'one' (view '" VIEW "'): 'ns1'") == 2);
    rcu_aux_read_lock();
    CHECK(repl_sub_zonestatus(snapshot_get_zone_in_view(acquire_zone_snapshot(), VIEW, "c.test."), b, sizeof(b)) && strcmp(b, "Feed: 'one', from upstream 'ns1'; ns0 is left alone until 2027-01-01 00:00:00 UTC: busy\n") == 0);
    rcu_aux_read_unlock();
}

static bool zone_feed_is(const char *zone, const char *feed);
/* The list of the zones that are older than their feed: name, age, in the order of KRM1 */
static uint8_t g_list[4000];
static size_t g_nlist;
static void older(const char *zone, uint32_t age) {
    g_nlist += wire(zone, g_list + g_nlist);
    ctl_put32(g_list + g_nlist, age);
    g_nlist += 4;
}
static int list_send(csub_t *s, uint8_t status) {
    while (s->token) CHECK(frame(20000) == 1);
    const uint64_t token = ++D.token;
    s->token = status == CTL_KCA_OK ? token : 0;
    FRAME(ctl_kca_put_begin(f_, token, s->num, 0, CTL_KCA_TIMES, NULL, s->from->id, NULL, 0));
    D.last = -1;
    if (g_nlist) data(token, g_list, g_nlist);
    end(token, status);
    if (status != CTL_KCA_OK) return -1;
    UNTIL(!s->token);
    return D.last;
}
static int64_t is_old(const char *zone) {        /* so many seconds ago it was the present one */
    const time_t ok = zone_is(VIEW, zone).ok;
    CHECK(ok > 0);
    return (int64_t)t_time() - ok;
}
static bool about(int64_t is, int64_t age) { return is >= age - 1 && is <= age + 30; }      /* (whole seconds of two clocks; and the test takes its time too, on a busy host) */
#define OLD(zone, age) about(is_old(zone), age)
static void aged(csub_t *s, uint32_t age) {      /* g1 gets a version that is so old */
    static uint32_t serial = 100;
    g_zone = (ctl_kca_zone_t){ .age = age };
    has(&U[0], "g1.test.", ++serial, 1, NULL);
    manifest(&U[0]);
    root(s);
    UNTIL(served("g1.test.", serial) && in_force(s));
}
/* Only FRESH confirms, as far back as it says, and not the zones that are older than their feed */
static void ages(void) {
    csub_t *s = sub_named("one");
    g_age = CTL_AGE_NONE;
    /* neither a manifest nor a zone that arrives is "now": a zone brings its age, and the others stay as old as they are */
    fresh_age(s, 200);
    go(60);
    const int64_t a0 = is_old("a.test.");
    CHECK(a0 < 100);                             /* (it was confirmed later than that) */
    g_zone.age = 500;
    has(&U[0], "g1.test.", 1, 1, NULL);
    has(&U[0], "g2.test.", 1, 1, NULL);
    manifest(&U[0]);
    unsigned states = s->states;
    root(s);
    UNTIL(served("g1.test.", 1) && served("g2.test.", 1) && s->states > states);
    has(&U[0], "g3.test.", 1, 1, NULL);
    manifest(&U[0]);
    states = s->states;
    root(s);
    UNTIL(served("g3.test.", 1) && s->states > states);
    go(60);
    CHECK(OLD("g1.test.", 500) && OLD("a.test.", a0) && in_force(s) && s->state_age <= a0 + 30);
    /* FRESH: nobody gets older by it, and an answer about another manifest is none */
    fresh_age(s, 300);
    UNTIL(OLD("g1.test.", 300));
    CHECK(OLD("a.test.", a0));
    fresh_age(s, 400);
    uint8_t other[48] = { 7 };
    FRAME(ctl_kca_put_fresh(f_, s->num, other, 0));
    go(100);
    CHECK(OLD("g1.test.", 300));
    /* the list: its zones have their own age, count from its beginning, and FRESH goes past them until the next list.  It comes in pieces of any size */
    g_nlist = 0;
    older("g1.test.", 250);
    older("g2.test.", 700);
    older("nobody.test.", 1);                    /* (a zone that is not here) */
    g_piece = 1;
    CHECK(list_send(s, CTL_KCA_OK) == CTL_KCA_TAKEN);
    g_piece = CTL_KCA_DATA_MAX;
    fresh_age(s, 0);
    UNTIL(OLD("g3.test.", 0));
    CHECK(OLD("g1.test.", 250) && OLD("g2.test.", 300));
    /* a new version of one of them, which is in the list still, and a manifest that comes into force: the marks stay */
    g_zone = (ctl_kca_zone_t){ .age = 600, .listed = true };
    has(&U[0], "g1.test.", 2, 1, NULL);
    manifest(&U[0]);
    root(s);
    UNTIL(served("g1.test.", 2) && in_force(s));
    fresh_age(s, 0);
    go(100);
    CHECK(OLD("g1.test.", 600) && OLD("g2.test.", 300) && OLD("g3.test.", 0));
    /* a list that breaks off: whoever one of the two names stands still.  A list that is wrong changes nothing for the better either */
    g_nlist = 0;
    older("g3.test.", 50);
    CHECK(list_send(s, CTL_KCA_BROKEN) == -1);
    go(60);
    const int64_t g3 = is_old("g3.test.");
    set_ok("a.test.", t_time() - 90);            /* (so that it can be seen when FRESH is through) */
    fresh_age(s, 0);
    UNTIL(OLD("a.test.", 0));
    CHECK(OLD("g1.test.", 600) && OLD("g2.test.", 300) && about(is_old("g3.test."), g3));
    for (int i = 0; i < 6; i++) {
        g_nlist = 0;
        older("g2.test.", 5);
        const size_t one = g_nlist;
        if (i == 0) older("g1.test.", 5);        /* the wrong order */
        if (i == 1) older("g2.test.", 5);        /* twice */
        if (i == 2) g_list[1] = 'G';
        if (i == 3) g_nlist--;                   /* cut off */
        if (i == 4) g_list[0] = 64;              /* no label */
        if (i == 5) {                            /* a name without an end */
            memset(g_list + one, 1, 600);
            g_nlist = one + 600;
        }
        CHECK(list_send(s, CTL_KCA_OK) == CTL_KCA_WRONG);
    }
    fresh_age(s, 0);
    go(100);
    CHECK(OLD("g1.test.", 600));
    up_t *const from = s->from;                  /* of another manifest: not now */
    s->from = &U[1];
    manifest(&U[1]);
    g_nlist = 0;
    CHECK(list_send(s, CTL_KCA_OK) == CTL_KCA_LATER);
    s->from = from;
    /* the next list has other names; one without any; and a new connection knows of no list */
    older("g3.test.", 60);
    CHECK(list_send(s, CTL_KCA_OK) == CTL_KCA_TAKEN);
    fresh_age(s, 0);
    UNTIL(OLD("g1.test.", 0) && OLD("g2.test.", 0));
    g_nlist = 0;
    older("g1.test.", 0);
    CHECK(list_send(s, CTL_KCA_OK) == CTL_KCA_TAKEN);
    g_nlist = 0;
    CHECK(list_send(s, CTL_KCA_OK) == CTL_KCA_TAKEN);
    aged(s, 1000);
    fresh_age(s, 20);
    UNTIL(OLD("g1.test.", 20));
    older("g1.test.", 900);
    CHECK(list_send(s, CTL_KCA_OK) == CTL_KCA_TAKEN);
    aged(s, 1000);
    fresh_age(s, 700);                           /* (a manifest that is another one has its own time, also an earlier one) */
    go(60);
    g_nlist = 0;
    older("g3.test.", 900);
    CHECK(list_send(s, CTL_KCA_OK) == CTL_KCA_TAKEN);
    set_ok("g3.test.", t_time() - 900);
    hello();
    UNTIL(D.lists == 1 && (s = sub_named("one"))->states == 1);
    s->from = from;
    CHECK(in_force(s) && about(s->state_age, 700));      /* (that of the manifest: there are zones here that were confirmed later, before it came) */
    fresh_age(s, 30);
    UNTIL(OLD("g1.test.", 30) && is_old("g3.test.") < 100);      /* (it was confirmed before, a little later) */
    /* the end: O + expire, whenever the zone came, and whatever arrives after that */
    g_zone = (ctl_kca_zone_t){ .age = 86400 + 100 };
    has(&U[0], "g4.test.", 1, 1, NULL);
    manifest(&U[0]);
    root(s);
    UNTIL(served("g4.test.", 1));
    fresh_age(s, 86400 + 50);
    go(100);
    CHECK(OLD("g4.test.", 86400 + 50) && expired("g4.test.") && !expired("g3.test."));
    fresh_age(s, 0);
    UNTIL(!expired("g4.test."));
    /* the clock of the wall goes a month forward, and back: nobody expires, and nobody gets younger */
    g_zone.age = 0;
    aged(s, 1000);
    atomic_store(&t_moved, 2000);
    const time_t right = time(NULL);
    for (int i = 0; i < 3; i++) {
        atomic_store(&t_now, i == 1 ? right + 30 * 86400 : i == 2 ? right - 30 * 86400 : right);
        UNTIL(OLD("g1.test.", 1000));
        CHECK(!expired("g1.test.") && !expired("g4.test.") && OLD("g4.test.", 0));
    }
    atomic_store(&t_now, 0);
    UNTIL(OLD("g1.test.", 1000));
    atomic_store(&t_moved, 2000000000);
    for (int i = 1; i <= 4; i++) {
        char n[20];
        snprintf(n, sizeof(n), "g%d.test.", i);
        has_not(&U[0], n);
    }
    manifest(&U[0]);
    root(s);
    UNTIL(in_force(s) && !zone_is(VIEW, "g1.test.").in);
    /* a zone goes over to a feed whose list was here before that: nobody knows whether the list names it, so it is not confirmed before the list has come again, which a STATE asks for */
    const unsigned lists = D.lists;
    conf(RC "replicate \"one\" { " UP " };\nreplicate \"two\" { " UP " };\nzone \"own.test\" { type master; };");
    UNTIL(D.lists > lists);
    s = sub_named("one");
    csub_t *const t = sub_named("two");
    t->from = &U[1];
    g_zone.age = 40;
    has(&U[0], "both.test.", 1, 1, NULL);
    has(&U[1], "other.test.", 1, 1, NULL);
    *uz(&U[1], "both.test.") = *uz(&U[0], "both.test.");
    manifest(&U[0]);
    manifest(&U[1]);
    root(s);
    UNTIL(served("both.test.", 1));
    root(t);
    UNTIL(in_force(t) && served("other.test.", 1));
    g_nlist = 0;
    older("both.test.", 5000);
    CHECK(list_send(t, CTL_KCA_OK) == CTL_KCA_TAKEN);
    fresh_age(t, 700);
    fresh_age(s, 0);
    UNTIL(OLD("both.test.", 0));
    has_not(&U[0], "both.test.");
    uz(&U[0], "both.test.")->s = (buf_t){ 0 };
    manifest(&U[0]);
    states = t->states;
    root(s);
    UNTIL(in_force(s) && zone_feed_is("both.test.", "two") && t->states > states);
    CHECK(OLD("both.test.", 0) && about(t->state_age, 700));             /* (it keeps its time, and that is none of this feed) */
    set_ok("both.test.", t_time() - 800);
    set_ok("other.test.", t_time() - 800);
    fresh_age(t, 0);
    UNTIL(OLD("other.test.", 0));
    CHECK(OLD("both.test.", 800));
    g_nlist = 0;
    CHECK(list_send(t, CTL_KCA_OK) == CTL_KCA_TAKEN);
    fresh_age(t, 0);
    UNTIL(OLD("both.test.", 0));
    conf(RC "replicate \"one\" { " UP " };\nzone \"own.test\" { type master; };");
    UNTIL(D.nsub == 1);
    has_not(&U[1], "both.test.");
    has_not(&U[1], "other.test.");
    g_zone.age = 0;
    g_age = 0;
    s = sub_named("one");
    fresh(s);
    UNTIL(!zone_is(VIEW, "both.test.").in && !zone_is(VIEW, "other.test.").in);
    go(60);
}

/* Never younger (the plan, A1): what was said is true of the moment when it was said, and of what it was said of */
static atomic_int t_busy;                        /* the thread is at work for so many ms, when it reads the settings of the next zone */
static void busy(void) { usleep((useconds_t)atomic_load(&t_busy) * 1000); }
static void never_younger(void) {
    csub_t *const s = sub_named("one");
    g_age = CTL_AGE_NONE;
    g_zone = (ctl_kca_zone_t){ .age = 1000 };
    has(&U[0], "y1.test.", 1, 1, NULL);
    has(&U[0], "y2.test.", 1, 1, NULL);
    manifest(&U[0]);
    root(s);
    UNTIL(served("y1.test.", 1) && served("y2.test.", 1) && in_force(s));
    CHECK(OLD("y1.test.", 1000));
    /* the list names y1, FRESH goes past it; and the next list, which does not name it, comes before the thread has told the zones of that FRESH */
    g_nlist = 0;
    older("y1.test.", 1000);
    CHECK(list_send(s, CTL_KCA_OK) == CTL_KCA_TAKEN);
    fresh_age(s, 0);
    g_nlist = 0;
    CHECK(list_send(s, CTL_KCA_OK) == CTL_KCA_TAKEN);
    UNTIL(OLD("y2.test.", 0));
    go(100);
    CHECK(OLD("y1.test.", 1000));
    /* the same when another karidns-ctrl comes, which knows of no list yet */
    older("y1.test.", 1000);
    CHECK(list_send(s, CTL_KCA_OK) == CTL_KCA_TAKEN);
    fresh_age(s, 0);
    up_t *const from = s->from;
    hello();
    UNTIL(D.lists == 1 && sub_named("one")->states == 1);
    csub_t *const n = sub_named("one");
    n->from = from;
    go(100);
    CHECK(OLD("y1.test.", 1000));
    /* a list of the manifest that was in force when it began, and another one is at its end: its times are not those of the versions that are here now */
    has(&U[0], "y2.test.", 2, 1, NULL);
    manifest(&U[0]);
    atomic_store(&t_wait, true);
    const unsigned waited = atomic_load(&t_waited);
    has(&U[0], "y3.test.", 1, 1, NULL);          /* (a change of the snapshot, which has to wait) */
    uint8_t old[48];
    memcpy(old, n->state, 48);
    manifest(&U[0]);
    root(n);
    UNTIL(atomic_load(&t_waited) > waited && !n->token && !n->nwant);
    const uint64_t token = ++D.token;
    n->token = token;
    FRAME(ctl_kca_put_begin(f_, token, n->num, 0, CTL_KCA_TIMES, NULL, old, NULL, 0));
    go(50);
    atomic_store(&t_wait, false);
    UNTIL(in_force(n));
    g_nlist = 0;
    older("y1.test.", 5);
    const unsigned later = D.done[CTL_KCA_LATER];
    data(token, g_list, g_nlist);
    end(token, CTL_KCA_OK);
    UNTIL(n->token != token);
    CHECK(D.done[CTL_KCA_LATER] == later + 1);
    UNTIL(served("y2.test.", 2) && served("y3.test.", 1));
    CHECK(OLD("y1.test.", 1000) && OLD("y2.test.", 1000));
    /* a FRESH that has waited in the pipe while the thread was at work: its age counts from before that */
    g_nlist = 0;
    CHECK(list_send(n, CTL_KCA_OK) == CTL_KCA_TAKEN);
    has(&U[0], "y3.test.", 2, 1, NULL);
    manifest(&U[0]);
    g_mode = HOLD;
    g_only = "y3.test.";
    root(n);
    UNTIL(in_force(n) && n->nwant == 1 && !n->token);
    g_mode = SERVE;
    g_only = NULL;
    atomic_store(&t_busy, 4000);
    atomic_store(&t_meanwhile, busy);
    CHECK(serve_one(n));
    fresh_age(n, 10);
    UNTIL(served("y3.test.", 2) && is_old("y2.test.") < 1000);
    CHECK(is_old("y2.test.") >= 13);
    has_not(&U[0], "y1.test.");
    has_not(&U[0], "y2.test.");
    has_not(&U[0], "y3.test.");
    manifest(&U[0]);
    g_zone.age = 0;
    g_age = 0;
    root(n);
    UNTIL(in_force(n) && !zone_is(VIEW, "y1.test.").in);
    go(60);
}

/* The rest of a list that is on its way (0: the whole of one), and FRESH, as karidns-ctrl has to do it (docs/kdctl1-spec.md 14.11): after every STATE the list comes again, also after one that came while
 * the list was on its way.  states: those that there were when it began */
static void list_and_fresh(csub_t *s, uint64_t t, unsigned states) {
    for (;; t = 0) {
        if (!t) {
            UNTIL(!s->token);
            states = s->states;
            s->token = t = ++D.token;
            FRAME(ctl_kca_put_begin(f_, t, s->num, 0, CTL_KCA_TIMES, NULL, s->from->id, NULL, 0));
            if (g_nlist) data(t, g_list, g_nlist);
        }
        end(t, CTL_KCA_OK);
        UNTIL(s->token != t);
        go(60);                                  /* (a STATE that is due has come) */
        if (s->states == states) break;
    }
    fresh_age(s, 0);
}
/* Two feeds, and the frames of their lists of older zones in every order that the two can have: a list is about its own feed, whatever comes between its frames */
static void two_lists(void) {
    const unsigned lists = D.lists;
    conf(RC "replicate \"one\" { " UP " };\nreplicate \"two\" { " UP " };\nzone \"own.test\" { type master; };");
    UNTIL(D.lists > lists);
    csub_t *const s[2] = { sub_named("one"), sub_named("two") };
    static const char *const OLDER[2] = { "p1.test.", "q1.test." }, *const FRESHER[2] = { "p2.test.", "q2.test." };
    uint8_t l[2][100];
    size_t n[2];
    g_age = CTL_AGE_NONE;
    g_zone = (ctl_kca_zone_t){ .age = 1000 };
    s[1]->from = &U[1];
    for (int f = 0; f < 2; f++) {
        has(&U[f], OLDER[f], 1, 1, NULL);
        has(&U[f], FRESHER[f], 1, 1, NULL);
        manifest(&U[f]);
        root(s[f]);
        UNTIL(served(OLDER[f], 1) && served(FRESHER[f], 1) && in_force(s[f]));
        n[f] = wire(OLDER[f], l[f]);
        ctl_put32(l[f] + n[f], 1000);
        n[f] += 4;
    }
    UNTIL(!s[0]->token && !s[1]->token);
    unsigned orders = 0;
    for (unsigned o = 0; o < 1024; o++) {        /* a bit for each of ten frames: whose it is */
        if (__builtin_popcount(o) != 5) continue;
        int at[2] = { 0, 0 };
        uint64_t token[2];
        for (int f = 0; f < 2; f++) set_ok(FRESHER[f], t_time() - 500);
        for (int k = 0; k < 10; k++) {
            const int f = o >> k & 1;
            switch (at[f]++) {
                case 0: s[f]->token = token[f] = ++D.token; FRAME(ctl_kca_put_begin(f_, token[f], s[f]->num, 0, CTL_KCA_TIMES, NULL, s[f]->from->id, NULL, 0)); break;
                case 1: data(token[f], l[f], 3); break;
                case 2: data(token[f], l[f] + 3, n[f] - 3); break;
                case 3: end(token[f], CTL_KCA_OK); break;
                default: fresh_age(s[f], 0); break;
            }
            if (o % 7 == 0) (void)frame(1);      /* (so that the thread sees some of them one by one) */
        }
        UNTIL(is_old(FRESHER[0]) < 100 && is_old(FRESHER[1]) < 100 && !s[0]->token && !s[1]->token);
        CHECK(OLD(OLDER[0], 1000) && OLD(OLDER[1], 1000));
        orders++;
    }
    CHECK(orders == 252);
    /* a zone goes over to a feed whose list is on its way and has gone past the name: it is not confirmed before the list has come again */
    has(&U[0], "both.test.", 1, 1, NULL);
    manifest(&U[0]);
    root(s[0]);
    UNTIL(served("both.test.", 1) && zone_feed_is("both.test.", "one"));
    *uz(&U[1], "both.test.") = *uz(&U[0], "both.test.");
    manifest(&U[1]);
    root(s[1]);
    UNTIL(in_force(s[1]) && !s[1]->token);
    go(60);
    const uint64_t t = s[1]->token = ++D.token;
    FRAME(ctl_kca_put_begin(f_, t, s[1]->num, 0, CTL_KCA_TIMES, NULL, s[1]->from->id, NULL, 0));
    g_nlist = 0;
    older("both.test.", 1000);
    data(t, g_list, g_nlist);
    unsigned states = s[1]->states;
    has_not(&U[0], "both.test.");
    uz(&U[0], "both.test.")->s = (buf_t){ 0 };
    manifest(&U[0]);
    root(s[0]);
    UNTIL(in_force(s[0]) && zone_feed_is("both.test.", "two"));
    set_ok("q2.test.", t_time() - 500);
    end(t, CTL_KCA_OK);
    fresh_age(s[1], 0);                          /* (it has crossed the STATE, which can wait for room in the pipe) */
    UNTIL(is_old("q2.test.") < 100 && s[1]->states > states);
    CHECK(OLD("both.test.", 1000));
    set_ok("q2.test.", t_time() - 500);
    list_and_fresh(s[1], 0, 0);
    UNTIL(is_old("q2.test.") < 100);
    CHECK(OLD("both.test.", 1000));
    /* it is a healthy one again: the list does not name it any more, and it is confirmed as the others are */
    g_nlist = 0;
    list_and_fresh(s[1], 0, 0);
    UNTIL(is_old("both.test.") < 100);
    /* a healthy one goes over while the list is on its way and has not named anything yet.  Nobody knows whether it will name this one, so the list has to come again; without that the zone would be taken for
     * an older one for good, and expire */
    has(&U[0], "well.test.", 1, 1, NULL);
    g_zone.age = 0;
    manifest(&U[0]);
    root(s[0]);
    UNTIL(served("well.test.", 1) && zone_feed_is("well.test.", "one"));
    *uz(&U[1], "well.test.") = *uz(&U[0], "well.test.");
    manifest(&U[1]);
    root(s[1]);
    UNTIL(in_force(s[1]) && !s[1]->token);
    list_and_fresh(s[1], 0, 0);                  /* (nothing is on the list before) */
    go(60);
    states = s[1]->states;
    const uint64_t e = s[1]->token = ++D.token;
    FRAME(ctl_kca_put_begin(f_, e, s[1]->num, 0, CTL_KCA_TIMES, NULL, s[1]->from->id, NULL, 0));
    has_not(&U[0], "well.test.");
    uz(&U[0], "well.test.")->s = (buf_t){ 0 };
    manifest(&U[0]);
    root(s[0]);
    UNTIL(in_force(s[0]) && zone_feed_is("well.test.", "two"));
    set_ok("well.test.", t_time() - 500);
    older(OLDER[1], 1000);
    data(e, g_list, g_nlist);
    list_and_fresh(s[1], e, states);
    UNTIL(is_old("well.test.") < 100);
    has_not(&U[1], "well.test.");
    g_nlist = 0;
    older("both.test.", 1000);
    g_zone.age = 1000;
    /* its new version comes for the feed that has had it, while the list of the one that has it now names it */
    const uz_t keep = *uz(&U[1], "both.test.");
    uz(&U[1], "both.test.")->s = (buf_t){ 0 };
    has_not(&U[1], "both.test.");
    *uz(&U[0], "both.test.") = keep;
    manifest(&U[0]);
    root(s[0]);
    UNTIL(in_force(s[0]));
    manifest(&U[1]);
    root(s[1]);
    UNTIL(in_force(s[1]) && zone_feed_is("both.test.", "one"));
    has(&U[0], "both.test.", 2, 1, NULL);
    manifest(&U[0]);
    g_mode = HOLD;
    g_only = "both.test.";
    root(s[0]);
    UNTIL(in_force(s[0]) && s[0]->nwant == 1 && !s[0]->token);
    const want_t w = s[0]->want[0];
    s[0]->nwant = 0;                             /* (it is answered further down) */
    *uz(&U[1], "both.test.") = *uz(&U[0], "both.test.");
    manifest(&U[1]);
    root(s[1]);
    UNTIL(in_force(s[1]));
    uz(&U[0], "both.test.")->s = (buf_t){ 0 };
    has_not(&U[0], "both.test.");
    manifest(&U[0]);
    root(s[0]);
    UNTIL(in_force(s[0]) && zone_feed_is("both.test.", "two") && !s[0]->token && !s[1]->token);
    go(60);
    states = s[1]->states;
    const uint64_t u = s[1]->token = ++D.token;
    FRAME(ctl_kca_put_begin(f_, u, s[1]->num, 0, CTL_KCA_TIMES, NULL, s[1]->from->id, NULL, 0));
    data(u, g_list, g_nlist);
    begin(s[0], &w, CTL_KCA_ZONE, w.id);
    data(s[0]->token, uz(&U[1], "both.test.")->s.p, uz(&U[1], "both.test.")->s.n);
    const uint64_t v = s[0]->token;
    end(v, CTL_KCA_OK);
    UNTIL(served("both.test.", 2) && s[0]->token != v);
    set_ok("q2.test.", t_time() - 500);
    list_and_fresh(s[1], u, states);
    UNTIL(is_old("q2.test.") < 100);
    CHECK(OLD("both.test.", 1000));
    g_nlist = 0;
    list_and_fresh(s[1], 0, 0);
    UNTIL(is_old("both.test.") < 100);
    g_mode = SERVE;
    g_only = NULL;
    for (int f = 0; f < 2; f++) has_not(&U[f], OLDER[f]), has_not(&U[f], FRESHER[f]);
    has_not(&U[1], "both.test.");
    g_zone.age = 0;
    g_age = 0;
    conf(RC "replicate \"one\" { " UP " };\nzone \"own.test\" { type master; };");
    UNTIL(D.nsub == 1);
    csub_t *const one = sub_named("one");
    manifest(&U[0]);
    root(one);
    UNTIL(in_force(one) && !zone_is(VIEW, "p1.test.").in && !zone_is(VIEW, "q1.test.").in && !zone_is(VIEW, "both.test.").in);
    go(60);
}

/* ---- the frames of three feeds in an order of chance ---- */

/* Eight zones that go from feed to feed, get new versions, and are older than their feed or not; lists that come piece by piece, break off, or are whole; FRESH; connections that begin again.  It is all as
 * karidns-ctrl may send it: FRESH only behind a list that came whole after the last STATE.  No zone may ever be younger than it is, and when all is quiet a FRESH confirms each one that is healthy */
#define WZ 8
#define WVER 400
static struct { int ver; time_t ok; bool old[WVER]; uz_t is; } W[WZ];                 /* the newest version; old: this version was last known to be the present one at g_wok */
static time_t g_wok;
typedef struct {
    const char *name;
    bool in[WZ];                                 /* what the upstream has now ... */
    int has[WZ];
    bool dirty;                                  /* ... and the server has not been given yet */
    unsigned no;                                 /* another one with each change of what the list says */
    struct { bool out, whole, again; uint64_t token; unsigned no; uint8_t b[600]; size_t n, at; } l;     /* the list that is on its way; whole: it waits for its DONE; again: a STATE has come since it began */
    bool told;                                   /* the server has the list as it is now: FRESH may come */
} wf_t;
static wf_t F3[3] = { { .name = "one" }, { .name = "two" }, { .name = "three" } };
static struct { unsigned young, stuck, moves, links, quiet, lists, broken, again, fresh; } g_w;

static const char *w_name(int z) {
    static char b[4][20];
    static unsigned k;
    snprintf(b[++k % 4], 20, "r%d.test.", z);
    return b[k % 4];
}
static int w_frame(int ms) {
    const int r = frame(ms);
    for (int f = 0; r == 1 && f < 3; f++) {
        wf_t *const x = &F3[f];
        const csub_t *const s = sub_named(x->name);
        if (D.f.type == CTL_KCA_STATE && s && s->num == D.f.sub) x->told = false, x->l.again = x->l.out;
        if (D.f.type != CTL_KCA_DONE || !x->l.out || x->l.token != D.f.token) continue;
        x->told = x->l.whole && D.f.state == CTL_KCA_TAKEN && !x->l.again && x->l.no == x->no && !x->dirty;
        g_w.lists++;
        g_w.again += x->l.again;
        x->l.out = false;
    }
    return r;
}
static bool w_too_young(int z) {
    const is_t is = zone_is(VIEW, w_name(z));
    return is.in && is.data && is.serial < WVER && W[z].old[is.serial] && is.ok > g_wok + 3;
}
static void w_look(void) {
    for (int z = 0; z < WZ; z++) {
        int k = 0;
        while (k < 20 && w_too_young(z)) k++, usleep(5000);      /* (an entry gets its version and its time one after the other) */
        if (k < 20) continue;
        const is_t is = zone_is(VIEW, w_name(z));
        printf("    too young: %s serial %u is %lld s old, and it is %lld\n", w_name(z), is.serial, (long long)(t_time() - is.ok), (long long)(t_time() - g_wok));
        g_w.young++;
        set_ok(w_name(z), g_wok);
    }
}
static void w_serve(int f) {
    csub_t *const s = sub_named(F3[f].name);
    if (s->token || !s->nwant) return;
    const want_t *const w = &s->want[0];
    const int z = w->object == CTL_KCA_ZONE && w->zone_len > 2 && w->zone[0] == 2 && w->zone[1] == 'r' ? w->zone[2] - '0' : -1;
    g_zone = (ctl_kca_zone_t){ 0 };
    if (z >= 0 && z < WZ && W[z].old[F3[f].has[z]]) g_zone = (ctl_kca_zone_t){ .age = (uint32_t)(t_time() - g_wok), .listed = true };
    g_mode = t_rand() % 12 == 0 ? BREAK : SERVE;
    (void)serve_one(s);
    g_mode = SERVE;
}
static void w_list(int f, bool quiet) {          /* its next frame, or it begins */
    wf_t *const x = &F3[f];
    csub_t *const s = sub_named(x->name);
    if (!x->l.out) {
        if (s->token || (x->told && (quiet || t_rand() % 4)) || x->dirty || !in_force(s)) return;      /* (it can come again at any moment: another zone of the upstream has got older) */
        x->told = false;
        x->l.n = x->l.at = 0;
        for (int z = 0; z < WZ; z++) {           /* (their names are in the order of KRM1) */
            if (!x->in[z] || !W[z].old[x->has[z]]) continue;
            x->l.n += wire(w_name(z), x->l.b + x->l.n);
            ctl_put32(x->l.b + x->l.n, (uint32_t)(t_time() - g_wok));
            x->l.n += 4;
        }
        x->l.no = x->no;
        x->l.out = true;
        x->l.whole = x->l.again = false;
        s->token = x->l.token = ++D.token;
        FRAME(ctl_kca_put_begin(f_, x->l.token, s->num, 0, CTL_KCA_TIMES, NULL, s->from->id, NULL, 0));
    } else if (x->l.whole) {
        return;
    } else if (t_rand() % 25 == 0) {
        end(x->l.token, CTL_KCA_BROKEN);
        s->token = 0;
        x->l.out = false;
        g_w.broken++;
    } else if (x->l.at < x->l.n) {
        size_t k = 1 + t_rand() % 8;
        if (k > x->l.n - x->l.at) k = x->l.n - x->l.at;
        data(x->l.token, x->l.b + x->l.at, k);
        x->l.at += k;
    } else {
        end(x->l.token, CTL_KCA_OK);
        x->l.whole = true;
    }
}
static void w_root(int f) {
    wf_t *const x = &F3[f];
    csub_t *const s = sub_named(x->name);
    if (!x->dirty || s->token) return;
    x->dirty = x->told = false;
    root(s);
}
static void w_fresh(int f) {
    const csub_t *const s = sub_named(F3[f].name);
    if (!F3[f].told || F3[f].dirty || !in_force(s)) return;
    g_w.fresh++;
    fresh_age(s, 0);
}
static void w_put(int f, int z, bool in) {       /* the upstream of f has the newest version of the zone, or does not have it */
    wf_t *const x = &F3[f];
    uz_t *const u = uz(&U[f], w_name(z));
    x->in[z] = in;
    x->has[z] = W[z].ver;
    const uz_t was = *u;
    *u = W[z].is;                                /* (the same octets for all feeds) */
    memcpy(u->name, was.name, sizeof(was.name));
    u->in = in;
    manifest(&U[f]);
    x->no++;
    x->dirty = true;
    x->told = false;
}
static void w_version(int z, bool old) {
    static up_t made;
    const buf_t was = W[z].is.s;
    uz(&made, w_name(z))->s = (buf_t){ 0 };
    W[z].is = *has(&made, w_name(z), (uint32_t)++W[z].ver, 1, NULL);
    W[z].old[W[z].ver] = old;
    for (int f = 0; f < 3; f++) {
        if (F3[f].in[z]) w_put(f, z, true);
        else uz(&U[f], w_name(z))->s = (buf_t){ 0 };
    }
    free(was.p);
}
static void w_change(void) {
    const int z = (int)(t_rand() % WZ), f = (int)(t_rand() % 3), what = (int)(t_rand() % 10);
    if (what < 4) {                              /* this feed gets it too */
        w_put(f, z, true);
    } else if (what < 7) {                       /* ... and the one that it is served from does not have it any more */
        for (int g = 0; g < 3; g++) {
            if (!F3[g].in[z] || F3[0].in[z] + F3[1].in[z] + F3[2].in[z] < 2 || !zone_is(VIEW, w_name(z)).in || !zone_feed_is(w_name(z), F3[g].name)) continue;
            g_w.moves++;
            w_put(g, z, false);
            break;
        }
    } else if (what == 7 && W[z].ver < WVER - 1) {
        w_version(z, t_rand() % 2);
    } else if (what == 8 && F3[f].in[z]) {
        w_put(f, z, false);
    } else if (what == 9 && W[z].old[W[z].ver]) {                      /* it is a healthy one again */
        W[z].old[W[z].ver] = false;
        for (int g = 0; g < 3; g++) F3[g].no++, F3[g].told = false;
    }
}
static void w_hello(void) {
    g_w.links++;
    hello();
    for (int f = 0; f < 3; f++) F3[f].l.out = F3[f].told = false, F3[f].dirty = true;
    for (const int64_t e = dns_mono_ms() + 20000; D.nsub < 3 && dns_mono_ms() < e;) (void)w_frame(1);
    CHECK(D.nsub == 3);
    for (int f = 0; f < 3; f++) sub_named(F3[f].name)->from = &U[f];
}
static bool w_all_there(void) {
    for (int f = 0; f < 3; f++) {
        const csub_t *const s = sub_named(F3[f].name);
        if (!F3[f].told || F3[f].dirty || !in_force(s) || s->nwant || s->token) return false;
    }
    for (int z = 0; z < WZ; z++) if ((F3[0].in[z] || F3[1].in[z] || F3[2].in[z]) && !served(w_name(z), (uint32_t)W[z].ver)) return false;
    return true;
}
/* Nothing changes any more: each zone comes, and FRESH confirms those that are healthy and no other */
static void w_quiet(void) {
    g_w.quiet++;
    int calm = 0;
    for (const int64_t e = dns_mono_ms() + 30000; calm < 8 && dns_mono_ms() < e;) {
        const bool any = w_frame(5) == 1;
        for (int f = 0; f < 3; f++) w_root(f), w_serve(f), w_list(f, true);
        calm = !any && w_all_there() ? calm + 1 : 0;
    }
    if (calm < 8) state_print();
    CHECK(calm == 8);
    for (int z = 0; z < WZ; z++) if (zone_is(VIEW, w_name(z)).data && !W[z].old[W[z].ver]) set_ok(w_name(z), t_time() - 500);
    for (int f = 0; f < 3; f++) w_fresh(f);
    for (int z = 0; z < WZ; z++) {
        if (!(F3[0].in[z] || F3[1].in[z] || F3[2].in[z]) || W[z].old[W[z].ver]) continue;
        int k = 0;
        while (k < 400 && is_old(w_name(z)) > 100) k++, (void)w_frame(5);
        if (k < 400) continue;
        printf("    stays old: %s serial %d is healthy, and no FRESH confirms it; it is of feed %s\n", w_name(z), W[z].ver, zone_feed_is(w_name(z), "one") ? "one" : zone_feed_is(w_name(z), "two") ? "two" : "three");
        g_w.stuck++;
    }
    w_look();
}
static void lists_at_random(void) {
    const unsigned lists = D.lists, steps = getenv("REPL_SUB_STEPS") ? (unsigned)atoi(getenv("REPL_SUB_STEPS")) : 16000;
    conf(RC "replicate \"one\" { " UP " };\nreplicate \"two\" { " UP " };\nreplicate \"three\" { " UP " };\nzone \"own.test\" { type master; };");
    UNTIL(D.lists > lists);
    g_age = CTL_AGE_NONE;
    g_loose = true;                              /* (a list that broke off gets no DONE) */
    g_wok = t_time() - 5000;
    w_hello();
    for (int z = 0; z < WZ; z++) w_version(z, z % 2), w_put(z % 3, z, true);
    const uint64_t was = t_seed;
    for (unsigned i = 0; i < steps; i++) {
        if (i == steps / 2) {
            t_seed = (uint64_t)time(NULL) * 1000003u + (uint64_t)getpid();
            printf("    seed %llu\n", (unsigned long long)t_seed);
            fflush(stdout);
        }
        const unsigned c = (unsigned)(t_rand() % 100);
        const int f = (int)(t_rand() % 3);
        if (c < 45) w_list(f, false);
        else if (c < 60) w_serve(f);
        else if (c < 72) w_fresh(f);
        else if (c < 80) w_root(f);
        else if (c < 83) w_change();
        else (void)w_frame(t_rand() % 3 == 0 ? 1 : 0);
        if (i % 16 == 0) w_look();
        if (i % 1000 == 999) w_quiet();
        if (i % 2000 == 500 + i / 2000 * 100) w_hello();
    }
    t_seed = was;
    printf("    (%u steps: %u moves, %u connections, %u lists, %u of them with a STATE beside them, %u broke off, %u FRESH, %u times quiet)\n", steps, g_w.moves, g_w.links, g_w.lists, g_w.again, g_w.broken, g_w.fresh, g_w.quiet);
    CHECK(g_w.young == 0 && g_w.stuck == 0);
    CHECK(g_w.moves > 0 && g_w.broken > 0);
    g_loose = false;
    for (int z = 0; z < WZ; z++) {
        for (int f = 0; f < 3; f++) has_not(&U[f], w_name(z)), uz(&U[f], w_name(z))->s = (buf_t){ 0 };
        free(W[z].is.s.p);
    }
    g_zone = (ctl_kca_zone_t){ 0 };
    g_age = 0;
    for (int f = 0; f < 3; f++) UNTIL(!sub_named(F3[f].name)->token);
    conf(RC "replicate \"one\" { " UP " };\nzone \"own.test\" { type master; };");
    UNTIL(D.nsub == 1);
    csub_t *const one = sub_named("one");
    manifest(&U[0]);
    root(one);
    UNTIL(in_force(one) && !zone_is(VIEW, "r0.test.").in);
    go(60);
}

/* The times of the SOA are held to the limits of this server, as for a secondary (docs/karidns.md): a zone does not expire before REFRESH + RETRY as they are used here, 300 and 500 at least */
static void soa_times(void) {
    static const struct { const char *soa, *limits; uint32_t expire; } BOUND[] = {
        { "60 30 120", "", 800 }, { "60 30 799", "", 800 }, { "60 30 801", "", 801 }, { "3600 600 120", "", 4200 }, { "60 30 120", "min-refresh-time 20; min-retry-time 10; ", 120 },
    };
    g_age = 0;
    g_zone = (ctl_kca_zone_t){ 0 };
    for (uint32_t k = 0; k < sizeof(BOUND) / sizeof(BOUND[0]); k++) {
        conf("options { %sremote-control { listen-on { 192.0.2.1; }; user \"p3\"; tx-user \"p4\"; }; };\nreplicate \"one\" { " UP " };\nzone \"own.test\" { type master; };", BOUND[k].limits);
        go(60);
        csub_t *const s = sub_named("one");
        g_soa = BOUND[k].soa;
        has(&U[0], "soa.test.", 1 + k, 1, NULL);
        g_soa = "3600 600 86400";
        manifest(&U[0]);
        root(s);
        UNTIL(served("soa.test.", 1 + k) && in_force(s));
        const uint32_t expire = zone_is(VIEW, "soa.test.").expire;
        const int64_t left = (int64_t)(zone_expire_deadline(snapshot_get_zone_in_view(acquire_zone_snapshot(), VIEW, "soa.test.")) - t_time());
        if (expire != BOUND[k].expire || left > expire || left < (int64_t)expire - 30) printf("SOA %s, %s: expires after %u s, in %lld s\n", BOUND[k].soa, BOUND[k].limits, expire, (long long)left);
        CHECK(expire == BOUND[k].expire && left <= expire && left >= (int64_t)expire - 30);
    }
    conf(RC "replicate \"one\" { " UP " };\nzone \"own.test\" { type master; };");
    go(60);
    has_not(&U[0], "soa.test.");
    manifest(&U[0]);
    root(sub_named("one"));
    UNTIL(!zone_is(VIEW, "soa.test.").in);
}

/* Steps: a manifest that nothing confirms, and it is newer than the last FRESH, as one of its zones.  Only STATE knows of that */
static bool status_is(const char *feed, repl_status_state_t state, const char *why);
static repl_status_t g_st;
static void steps(void) {
    csub_t *s = sub_named("one");
    g_age = CTL_AGE_NONE;
    g_zone = (ctl_kca_zone_t){ .age = 1000 };
    has(&U[0], "y1.test.", 1, 1, NULL);
    has(&U[0], "y2.test.", 1, 1, NULL);
    manifest(&U[0]);
    root(s);
    UNTIL(served("y1.test.", 1) && served("y2.test.", 1) && in_force(s));
    fresh_age(s, 200);
    UNTIL(OLD("y1.test.", 200) && OLD("y2.test.", 200));
    FRAME(ctl_kca_put_link(f_, s->num, 0, 1, "in use, and 7 changes behind"));
    g_zone.age = g_manifest.age = 50;
    for (uint32_t v = 2; v <= 4; v++) {          /* (several, one directly after the other) */
        has(&U[0], "y1.test.", v, 1, NULL);
        manifest(&U[0]);
        root(s);
        UNTIL(in_force(s) && served("y1.test.", v));
    }
    UNTIL(status_is("one", REPL_ST_BEHIND, "its lists come later than they change, not confirmed since 20") && strstr(g_st.why, "'ns1': in use, and 7 changes behind"));
    up_t *const from = s->from;
    hello();
    UNTIL(D.lists == 1 && sub_named("one")->states == 1);
    s = sub_named("one");
    s->from = from;
    CHECK(in_force(s) && s->first_age < 100);      /* (the feed itself: 200) */
    g_manifest.age = CTL_AGE_NONE;
    go(60);
    CHECK(OLD("y1.test.", 50) && OLD("y2.test.", 200) && status_is("one", REPL_ST_BEHIND, "its lists come later") && about(g_st.age, 200));
    /* a version that is newer than its manifest: the next FRESH is not said of it, before a manifest names it */
    has(&U[0], "y2.test.", 2, 1, NULL);
    manifest(&U[0]);
    g_mode = HOLD;
    g_only = "y2.test.";
    root(s);
    UNTIL(in_force(s) && s->nwant == 1 && !s->token);
    has(&U[0], "y2.test.", 3, 1, NULL);
    g_mode = SERVE;
    g_only = NULL;
    UNTIL(served("y2.test.", 3));
    fresh(s);
    UNTIL(OLD("y1.test.", 0));
    CHECK(OLD("y2.test.", 50));
    manifest(&U[0]);
    root(s);
    UNTIL(in_force(s));
    fresh(s);
    UNTIL(OLD("y2.test.", 0));
    FRAME(ctl_kca_put_link(f_, s->num, 0, 1, "in use"));
    has_not(&U[0], "y1.test.");
    has_not(&U[0], "y2.test.");
    manifest(&U[0]);
    g_zone.age = 0;
    g_age = 0;
    root(s);
    UNTIL(in_force(s) && !zone_is(VIEW, "y1.test.").in);
    go(60);
}

/* A FRESH with its mark: the moment is here what it was at karidns-ctrl, and goes back to the next one as that */
static void exact(void) {
    csub_t *s = sub_named("one");
    has(&U[0], "y9.test.", 1, 1, NULL);
    manifest(&U[0]);
    root(s);
    UNTIL(in_force(s) && served("y9.test.", 1));
    const ctl_when_t when = dns_mono_ms() + 1234;                        /* (later than what it had before) */
    usleep(1300000);
    uint8_t b[CTL_KCA_HDR + 100];
    const size_t n = ctl_kca_put_fresh(b, s->num, s->from->id, ctl_age(dns_mono_ms(), when));
    ctl_kca_put_mark(b, dns_mono_ms(), when);
    put_out(b, n);
    go(100);
    up_t *const from = s->from;
    hello();
    UNTIL(D.lists == 1 && sub_named("one")->states == 1);
    s = sub_named("one");
    s->from = from;
    if (s->state_when != when) printf("%lld ms too late\n", (long long)(s->state_when - when));
    CHECK(s->state_when == when);
    has_not(&U[0], "y9.test.");
    manifest(&U[0]);
    root(s);
    UNTIL(in_force(s) && !zone_is(VIEW, "y9.test.").in);
    go(60);
}

/* What kd-repl is told of a feed that it gives on */
static uint64_t g_state;
static ctl_when_t g_confirmed;
static bool relay_is(const uint8_t *id, bool news) {      /* this manifest, with another state than the last one that was asked for, or with the same */
    repl_relay_t r;
    if (!repl_relay_get(VIEW, "one", &r)) return false;
    const bool is = memcmp(repl_manifest_id(r.manifest), id, 48) == 0 && (r.state != g_state) == news;
    repl_relay_drop(&r);
    return is;
}
static void relay_mark(void) {
    repl_relay_t r;
    CHECK(repl_relay_get(VIEW, "one", &r));
    g_state = r.state;
    g_confirmed = r.confirmed;
    repl_relay_drop(&r);
}
#define RELAY(id, news) do { UNTIL(relay_is(id, news)); relay_mark(); } while (0)
static bool confirmed_since(ctl_when_t t) {
    repl_relay_t r;
    CHECK(repl_relay_get(VIEW, "one", &r));
    const bool is = r.confirmed > t;
    repl_relay_drop(&r);
    return is;
}
static bool manifest_has(const repl_relay_t *r, const char *zone) {
    uint8_t w[256];
    const size_t n = wire(zone, w);
    return repl_manifest_find(r->manifest, w, n, NULL) == 1;
}
static void relay(void) {
    csub_t *const s = sub_named("one");
    repl_relay_t r, none;
    g_age = CTL_AGE_NONE;
    has(&U[0], "r1.test.", 1, 1, NULL);
    has(&U[0], "r2.test.", 1, 1, NULL);
    manifest(&U[0]);
    root(s);
    UNTIL(served("r1.test.", 1) && served("r2.test.", 1) && in_force(s));
    fresh(s);
    go(100);
    CHECK(!repl_relay_get(VIEW, "two", &none) && !repl_relay_get("other", "one", &none) && !none.manifest);
    RELAY(U[0].id, true);
    /* all of them are confirmed: nothing is another one but the time */
    const ctl_when_t was = g_confirmed;
    fresh(s);
    UNTIL(confirmed_since(was));
    go(60);
    CHECK(relay_is(U[0].id, false));
    /* one gets older than the feed, stays so, and is confirmed again */
    g_nlist = 0;
    older("r1.test.", 5000);
    CHECK(list_send(s, CTL_KCA_OK) == CTL_KCA_TAKEN);
    fresh(s);
    RELAY(U[0].id, true);
    go(60);
    relay_mark();
    const ctl_when_t then = g_confirmed;
    fresh(s);
    UNTIL(confirmed_since(then));
    go(60);
    CHECK(relay_is(U[0].id, false));
    /* ... and is a little younger, but still older than the feed */
    go(1500);
    fresh(s);
    go(60);
    CHECK(relay_is(U[0].id, false));
    g_nlist = 0;
    older("r1.test.", 1);
    CHECK(list_send(s, CTL_KCA_OK) == CTL_KCA_TAKEN);
    RELAY(U[0].id, true);
    g_nlist = 0;
    CHECK(list_send(s, CTL_KCA_OK) == CTL_KCA_TAKEN);
    fresh(s);
    RELAY(U[0].id, true);
    /* a new version: the manifest first, then the zone.  The old manifest stays as long as somebody has it */
    CHECK(repl_relay_get(VIEW, "one", &r) && manifest_has(&r, "r1.test.") && manifest_has(&r, "r2.test."));
    has(&U[0], "r1.test.", 2, 1, NULL);
    has_not(&U[0], "r2.test.");
    manifest(&U[0]);
    g_mode = HOLD;
    g_only = "r1.test.";
    root(s);
    UNTIL(in_force(s));
    RELAY(U[0].id, true);
    go(60);
    CHECK(served("r1.test.", 1));
    relay_mark();
    g_mode = SERVE;
    g_only = NULL;
    UNTIL(served("r1.test.", 2));
    RELAY(U[0].id, true);
    CHECK(manifest_has(&r, "r2.test.") && memcmp(repl_manifest_id(r.manifest), U[0].id, 48) != 0);
    repl_relay_drop(&r);
    /* one without any zone is given on as every other */
    const uint32_t a = zone_is(VIEW, "a.test.").serial;
    bool in[sizeof(U[0].z) / sizeof(U[0].z[0])];
    for (int i = 0; i < U[0].n; i++) in[i] = U[0].z[i].in, U[0].z[i].in = false;
    manifest(&U[0]);
    root(s);
    UNTIL(in_force(s));
    RELAY(U[0].id, true);
    CHECK(!zone_is(VIEW, "r1.test.").in && repl_relay_get(VIEW, "one", &r) && repl_manifest_count(r.manifest) == 0);
    repl_relay_drop(&r);
    for (int i = 0; i < U[0].n; i++) U[0].z[i].in = in[i];
    has_not(&U[0], "r1.test.");
    manifest(&U[0]);
    root(s);
    g_age = 0;
    UNTIL(in_force(s) && served("a.test.", a));
    fresh(s);
    go(60);
    printf("    (the same %u times, another one %u times)\n", g_relay.same, g_relay.news);
    CHECK(g_relay.same > 5 && g_relay.news > 5);
}

/* What karictl replstatus says */
static bool status_is(const char *feed, repl_status_state_t state, const char *why) {
    static repl_status_t all[REPL_STATUS_MAX];
    const size_t n = repl_sub_status(all);
    for (size_t i = 0; i < n; i++) if (strcmp(all[i].feed, feed) == 0 && strcmp(all[i].view, VIEW) == 0) g_st = all[i];
    return strcmp(g_st.feed, feed) == 0 && g_st.state == state && strstr(g_st.why, why) && (why[0] || !g_st.why[0]);
}
#define STATUS(state_, why_) do { \
        const int64_t end_ = dns_mono_ms() + 20000; \
        while (!status_is("one", state_, why_) && dns_mono_ms() < end_) go(20); \
        if (!status_is("one", state_, why_)) printf("state %d: %s\n", (int)g_st.state, g_st.why); \
        CHECK(status_is("one", state_, why_)); \
    } while (0)
static bool zonestatus_has(const char *zone, const char *what) {
    char t[1000] = "";
    rcu_aux_read_lock();
    (void)repl_sub_zonestatus(snapshot_get_zone_in_view(acquire_zone_snapshot(), VIEW, zone), t, sizeof(t));
    rcu_aux_read_unlock();
    return strstr(t, what) != NULL;
}
static void status(void) {
    csub_t *const s = sub_named("one");
    char t[40];
    g_age = 0;
    FRAME(ctl_kca_put_link(f_, s->num, 0, 1, "in use"));
    has(&U[0], "s1.test.", 1, 1, NULL);
    g_zone.age = 5000;                           /* (the first one that expires) */
    has(&U[0], "s2.test.", 1, 1, NULL);
    bool away[ZONES];                            /* (the names without a version that other tests have left there) */
    for (int i = 0; i < U[0].n; i++) if ((away[i] = U[0].z[i].in && !U[0].z[i].there)) U[0].z[i].in = false;
    const int naway = U[0].n;
    uz(&U[0], "lost.test.")->in = true;
    manifest(&U[0]);
    g_mode = HOLD;
    g_only = "s2.test.";
    root(s);
    UNTIL(in_force(s) && served("s1.test.", 1));
    STATUS(REPL_ST_BEHIND, "s2.test. has not come yet");
    CHECK(g_st.missing == 1 && g_st.zones >= 3 && g_st.up == 1 && g_st.nup == 1 && strcmp(g_st.upstream, "ns1") == 0 && g_st.age < 60 && g_st.unavailable == 1 && g_st.held == 0);
    CHECK(strstr(g_st.why, "; lost.test. has no version at the upstream") && !strstr(g_st.why, "expires"));      /* (it never had data here) */
    FRAME(ctl_kca_put_link(f_, s->num, 0, 0, "it does not give a zone"));
    fresh(s);
    STATUS(REPL_ST_BEHIND, "s2.test. has not come yet, 'ns1': it does not give a zone; lost.test. has");
    FRAME(ctl_kca_put_link(f_, s->num, 0, 1, "in use"));
    g_mode = SERVE;
    g_only = NULL;
    UNTIL(served("s2.test.", 1));
    uz(&U[0], "lost.test.")->in = false;
    manifest(&U[0]);
    root(s);
    STATUS(REPL_ST_OK, "");
    CHECK(g_st.missing == 0 && g_st.unavailable == 0 && g_st.refused == 0);
    /* s1 gets old: a new version that was the present one so long ago */
    g_age = CTL_AGE_NONE;
    has(&U[0], "s1.test.", 2, 1, NULL);
    manifest(&U[0]);
    root(s);
    UNTIL(served("s1.test.", 2) && in_force(s));
    g_zone.age = 0;                              /* (a younger one, which came later) */
    has(&U[0], "s3.test.", 1, 1, NULL);
    manifest(&U[0]);
    root(s);
    UNTIL(served("s3.test.", 1) && in_force(s));
    g_zone.age = 5000;
    UNTIL(status_is("one", REPL_ST_STALE, "s1.test. is older than its feed at the upstream, not confirmed since 20") && strcmp(g_st.first, "s1.test.") == 0 && about(g_st.expires, time(NULL) - 5000 + 86400 - 30));
    /* the clock of the wall goes on by a day */
    atomic_store(&t_moved, 2000);
    atomic_store(&t_now, time(NULL) + 86400);
    UNTIL(status_is("one", REPL_ST_STALE, "s1.test. is older") && about(g_st.expires, t_time() - 5000 + 86400 - 30));
    atomic_store(&t_now, 0);
    UNTIL(status_is("one", REPL_ST_STALE, "s1.test. is older") && about(g_st.expires, time(NULL) - 5000 + 86400 - 30));
    atomic_store(&t_moved, 2000000000);
    g_zone.age = 0;
    /* the upstream has no version of s1 any more */
    const int said = logged("have no version at the upstream any more; they stay until they expire: 1, for example s1.test. of feed 'one' (view '" VIEW "')");
    CHECK(said == 0 && zonestatus_has("s1.test.", "Feed: 'one'") && !zonestatus_has("s1.test.", "Upstream:"));
    uz(&U[0], "s1.test.")->there = false;
    manifest(&U[0]);
    root(s);
    UNTIL(in_force(s));
    const time_t last = time(NULL) - 5000 + 86400;
    STATUS(REPL_ST_BEHIND, "s1.test. has no version at the upstream and expires ");
    bool date = false;                           /* (the date of that) */
    for (time_t at = last - 30; at < last + 60; at++) date = date || strstr(g_st.why, utc(at, t));
    CHECK(date && g_st.unavailable == 1 && served("s1.test.", 2) && zonestatus_has("s1.test.", "Upstream: it names the zone and has no version of it now"));
    UNTIL(logged("(ctrl.feed.down) zones that are served from feeds of other servers have no version at the upstream any more; they stay until they expire: 1, for example s1.test. of feed 'one' (view '" VIEW "')") == 1);
    has_not(&U[0], "s3.test.");                  /* (another list, and it is still so: that is said once) */
    manifest(&U[0]);
    root(s);
    UNTIL(in_force(s));
    go(100);
    CHECK(logged("have no version at the upstream any more; they stay until they expire") == 1);
    uz(&U[0], "s1.test.")->there = true;
    /* something else has the name */
    has(&U[0], "own.test.", 7, 1, NULL);
    manifest(&U[0]);
    root(s);
    UNTIL(in_force(s));
    fresh(s);                                    /* (s1 too: what is said of the first zone that expires goes with it) */
    STATUS(REPL_ST_REFUSED, "for example own.test., which the configuration has");
    UNTIL(status_is("one", REPL_ST_REFUSED, "for example own") && g_st.expires > time(NULL) + 86400 - 60);
    CHECK(g_st.refused == 1 && g_st.missing == 0);
    has_not(&U[0], "own.test.");
    manifest(&U[0]);
    root(s);
    UNTIL(in_force(s));
    fresh(s);
    STATUS(REPL_ST_OK, "");
    const time_t first = g_st.expires;           /* (nothing but the time is another one) */
    go(2500);
    fresh(s);
    UNTIL(status_is("one", REPL_ST_OK, "") && g_st.expires > first + 1);
    /* a rule is against it, which is more than one that has not come */
    conf("options { max-records 20; remote-control { listen-on { 192.0.2.1; }; user \"p3\"; tx-user \"p4\"; }; };\nreplicate \"one\" { " UP " };\nzone \"own.test\" { type master; };");
    has(&U[0], "s2.test.", 2, 40, NULL);
    manifest(&U[0]);
    g_mode = HOLD;
    g_only = "s2.test.";
    root(s);
    UNTIL(in_force(s));
    STATUS(REPL_ST_BEHIND, "s2.test. has not come yet");
    go(200);
    g_mode = SERVE;
    g_only = NULL;
    STATUS(REPL_ST_BEHIND, "a rule of this server refuses s2.test.");
    conf(RC "replicate \"one\" { " UP " };\nzone \"own.test\" { type master; };");
    UNTIL(served("s2.test.", 2));
    STATUS(REPL_ST_OK, "");
    /* a list of which a part has not come */
    has(&U[0], "s2.test.", 3, 1, NULL);
    manifest(&U[0]);
    g_mode = HOLD;
    root(s);
    STATUS(REPL_ST_BEHIND, "a newer list is being fetched");
    g_mode = SERVE;
    UNTIL(served("s2.test.", 3));
    /* nobody confirms it: karidns-ctrl says so, or the time does */
    FRAME(ctl_kca_put_link(f_, s->num, 0, 0, "no answer"));
    fresh(s);
    go(100);
    CHECK(status_is("one", REPL_ST_OK, ""));     /* (not at once) */
    STATUS(REPL_ST_STALE, "not confirmed since 20");
    CHECK(strstr(g_st.why, " UTC, nothing comes from 'ns1': no answer") && strcmp(g_st.upstream, "ns1") == 0 && zonestatus_has("s2.test.", "no answer"));
    FRAME(ctl_kca_put_link(f_, s->num, 0, 1, "in use"));
    fresh(s);
    STATUS(REPL_ST_OK, "");
    has(&U[0], "s2.test.", 4, 1, NULL);
    manifest(&U[0]);
    root(s);
    UNTIL(served("s2.test.", 4) && in_force(s));
    fresh_age(s, REPL_SUB_STALE_S + 1);
    STATUS(REPL_ST_STALE, "'ns1' does not reach the server where the zones begin");
    CHECK(g_st.age > REPL_SUB_STALE_S);
    /* ... and what it is that cannot be used: the list of the ages, a list that is wrong, and one that is too long */
    g_nlist = 0;
    older("s2.test.", 5);
    CHECK(list_send(s, CTL_KCA_BROKEN) == -1);
    STATUS(REPL_ST_STALE, "'ns1': its list of the zones that are older could not be read to the end");
    fresh(s);
    STATUS(REPL_ST_OK, "");
    uint8_t id[48];
    memcpy(id, s->from->id, 48);
    id[0] ^= 1;
    begin(s, NULL, CTL_KCA_ROOT, id);
    data(s->token, s->from->root, s->from->root_len);
    end(s->token, CTL_KCA_OK);
    STATUS(REPL_ST_BEHIND, "what came of its newest list is not what its id says");
    fresh(s);
    STATUS(REPL_ST_OK, "");
    atomic_store(&t_most, 1);
    has(&U[0], "s3.test.", 1, 1, NULL);
    manifest(&U[0]);
    root(s);
    STATUS(REPL_ST_BEHIND, "its newest list has more zones than this server may take");
    atomic_store(&t_most, 1000000);
    has_not(&U[0], "s3.test.");
    manifest(&U[0]);
    root(s);
    UNTIL(in_force(s));
    fresh(s);
    STATUS(REPL_ST_OK, "");
    /* a zone { } goes, and is held over until the feed has said again that it does not have it */
    g_age = CTL_AGE_NONE;
    zone_file();
    conf(RC "replicate \"one\" { " UP " };\nzone \"own.test\" { type master; };\nzone \"h.test\" { type master; file \"%s\"; };", t_file);
    go(200);
    CHECK(status_is("one", REPL_ST_OK, "") && g_st.held == 0);
    conf(RC "replicate \"one\" { " UP " };\nzone \"own.test\" { type master; };");
    UNTIL(status_is("one", REPL_ST_OK, "") && g_st.held == 1);
    fresh(s);
    UNTIL(status_is("one", REPL_ST_OK, "") && g_st.held == 0);
    unlink(t_file);
    has_not(&U[0], "s1.test.");
    has_not(&U[0], "s2.test.");
    uz(&U[0], "lost.test.")->in = false;
    for (int i = 0; i < naway; i++) U[0].z[i].in = U[0].z[i].in || away[i];
    manifest(&U[0]);
    g_age = 0;
    root(s);
    UNTIL(in_force(s) && !zone_is(VIEW, "s1.test.").in);
    go(60);
}

/* Who has a name: the configuration, or who came first; and a feed that goes hands its zones to another one that has them */
static void names(void) {
    #define OWN_SAID logged("are not taken, because something else has the name here: 1, for example own.test. of feed 'one' (view '" VIEW "'), which the configuration has")
    const unsigned said = OWN_SAID;                 /* (other tests have it too) */
    const unsigned lists = D.lists;
    has(&U[0], "own.test.", 7, 1, NULL);
    manifest(&U[0]);
    csub_t *s = sub_named("one");
    root(s);
    UNTIL(in_force(s) && OWN_SAID == said + 1);
    CHECK(zone_is(VIEW, "own.test.").source == ZONE_SRC_CONFIG);
    /* it goes from the configuration: the feed has it.  a.test comes into it: it is gone from the feed's zones at once */
    conf(RC "replicate \"one\" { " UP " };\nreplicate \"two\" { " UP " };\nzone \"a.test\" { type master; };");
    UNTIL(D.lists == lists + 1 && served("own.test.", 7) && zone_is(VIEW, "a.test.").source == ZONE_SRC_CONFIG);
    csub_t *t = sub_named("two");
    CHECK(t && t->num > s->num);
    /* the second feed has the same b, another c and one of its own.  Nothing changes hands */
    has(&U[1], "c.test.", 50, 1, NULL);
    has(&U[1], "d.test.", 51, 1, NULL);
    manifest(&U[1]);
    t->from = &U[1];
    root(t);
    UNTIL(in_force(t) && served("d.test.", 51) && logged("c.test. of feed 'two' (view '" VIEW "'), which another feed has") == 1);
    go(60);
    CHECK(served("c.test.", 2));
    const uint64_t c = zone_is(VIEW, "c.test.").id;
    /* the first one lets c go: it is never away, and has the version of the other one soon */
    has_not(&U[0], "c.test.");
    manifest(&U[0]);
    g_mode = HOLD;
    g_only = "c.test.";
    s = sub_named("one");
    s->from = &U[0];
    root(s);
    UNTIL(in_force(s));
    go(60);
    CHECK(served("c.test.", 2) && zone_is(VIEW, "c.test.").id == c);
    g_mode = SERVE;
    g_only = NULL;
    UNTIL(served("c.test.", 50) && zone_is(VIEW, "c.test.").id == c);
    /* the whole first feed goes with a reload: b is in the other one by now, own is in none.  The other one has said what it has before that, so own stays until it says something again */
    has(&U[1], "b.test.", 2, 1, NULL);
    manifest(&U[1]);
    root(t);
    UNTIL(in_force(t));
    go(60);
    const uint64_t b = zone_is(VIEW, "b.test.").id;
    conf(RC "replicate \"two\" { " UP " };\nzone \"a.test\" { type master; };");
    UNTIL(D.lists == lists + 2);
    t = sub_named("two");
    go(200);
    repl_relay_t r;
    CHECK(!repl_relay_get(VIEW, "one", &r));     /* (the feed is gone) */
    UNTIL(status_is("two", REPL_ST_OK, "") && g_st.held >= 1);
    CHECK(D.nsub == 1 && zone_is(VIEW, "b.test.").id == b && served("own.test.", 7) && served("d.test.", 51));
    fresh(t);
    UNTIL(!zone_is(VIEW, "own.test.").in);
    UNTIL(status_is("two", REPL_ST_OK, "") && g_st.held == 0);
    go(60);
    CHECK(zone_is(VIEW, "b.test.").id == b && served("d.test.", 51) && served("c.test.", 50));
    /* no feed in the view: its zones go with the reload */
    conf(RC "zone \"a.test\" { type master; };");
    CHECK(!zone_is(VIEW, "b.test.").in && !zone_is(VIEW, "d.test.").in && zone_is(VIEW, "a.test.").in);
    UNTIL(D.lists == lists + 3 && D.nsub == 0);
}

/* Two views, and a karidns-ctrl that ends and is started again: everything is said to the new one, and nothing goes meanwhile */
#define TWO "view \"in\" { match-clients { 192.0.2.0/24; }; replicate \"one\" { " UP " }; };\nview \"out\" { match-clients { any; }; replicate \"two\" { " UP " }; zone \"x.test\" { type master; }; };\n"
static void new_ctrl(void) {
    close(D.in);
    close(D.out);
    hello();
    UNTIL(D.lists == 1);
    for (unsigned i = 0; i < D.nsub; i++) D.s[i].from = strcmp(D.s[i].feed, "one") == 0 ? &U[0] : &U[1];
}
static void restarts(void) {
    conf(RC TWO);
    UNTIL(D.nsub == 2);
    csub_t *s = sub_named("one"), *t = sub_named("two");
    CHECK(t->num == s->num + 1);
    const uint32_t num = s->num;
    s->from = &U[0];
    t->from = &U[1];
    has(&U[0], "b.test.", 3, 20000, NULL);       /* (it takes more than one DATA) */
    manifest(&U[0]);
    root(s);
    root(t);
    UNTIL(in_force(s) && in_force(t));
    UNTIL(zone_is("in", "b.test.").serial == 3 && zone_is("out", "b.test.").serial == 2 && zone_is("out", "c.test.").data && !zone_is("in", "c.test.").in);
    for (int i = 0; i < 12; i++) {
        has(&U[0], "b.test.", 10 + (uint32_t)i, 20000, NULL);
        manifest(&U[0]);
        s = sub_named("one");
        go(1);
        if (!s->token) root(s);
        for (int k = i; k > 0; k--) (void)frame(20), (void)serve_one(s);
        new_ctrl();
        CHECK(zone_is("in", "b.test.").data && zone_is("out", "c.test.").data);
        s = sub_named("one");
        CHECK(D.nsub == 2 && s->num == num);
    }
    UNTIL(s->states == 1);
    root(s);
    UNTIL(in_force(s) && zone_is("in", "b.test.").serial == 21);
    CHECK(logged("ctrl.link.broken") == 0);
    /* it ends for good: everything stays, reloads too */
    close(D.in);
    close(D.out);
    conf(RC TWO);
    usleep(100000);
    CHECK(zone_is("in", "b.test.").serial == 21 && zone_is("out", "c.test.").data);
    hello();
    UNTIL(D.lists == 1);
}

/* What karidns-ctrl can do wrong: the connection ends, it is said, and the zones stay */
static void hostile(void) {
    static const char *const WHY[] = { "has sent what is no frame of KCA1", "names a feed that there never was", "sends two objects of a feed at a time", "sends two objects with one number",
        "sends what is not needed", "sends another object than the one that is needed", "takes back what is not needed", "speaks another version of KCA1", "sends objects without a look at the answers" };
    for (unsigned k = 0; k < sizeof(WHY) / sizeof(WHY[0]); k++) {
        new_ctrl();
        csub_t *const s = sub_named("one"), *const t = sub_named("two");
        const unsigned n = logged(WHY[k]);
        uint8_t id[48] = { 1 }, w[256];
        g_loose = true;
        want_t need = { .need = 4000000, .object = CTL_KCA_BUCKET };
        switch (k) {
            case 0: put_out((const uint8_t *)"xxxxxxxxxxxxxxxxxxxxxxxx", 20); break;
            case 1: FRAME(ctl_kca_put_fresh(f_, 77, id, 0)); break;
            case 2: begin(s, NULL, CTL_KCA_ROOT, id), begin(s, NULL, CTL_KCA_ROOT, id); break;
            case 3: begin(s, NULL, CTL_KCA_ROOT, id), D.token--, begin(t, NULL, CTL_KCA_ROOT, id); break;
            case 4: begin(s, &need, CTL_KCA_BUCKET, id); break;
            case 5:
                g_mode = HOLD;
                has(&U[0], "e.test.", 100 + k, 1, NULL);
                manifest(&U[0]);
                root(s);
                UNTIL(s->nwant > 0);
                need = s->want[0];
                need.zone_len = (uint16_t)wire("a.test.", w);
                memcpy(need.zone, w, need.zone_len);
                UNTIL(!s->token);
                begin(s, &need, CTL_KCA_ZONE, id);
                g_mode = SERVE;
                break;
            case 6: FRAME(ctl_kca_put_not_there(f_, 4000000, s->num)); break;
            case 7:
                close(D.in);
                close(D.out);
                g_ended = false;
                hands();
                (void)ctl_kca_put_hello(w);
                w[13] = CTL_KCA_VERSION + 1;
                put_out(w, CTL_KCA_HDR + 4);
                break;
            default:
                for (int i = 0; i < 200000 && !g_ended; i++) {      /* (it does not read) */
                    begin(s, NULL, CTL_KCA_ROOT, id);
                    end(s->token, CTL_KCA_OK);
                }
                break;
        }
        ended();
        g_loose = false;
        CHECK(logged(WHY[k]) == n + 1 && zone_is("in", "b.test.").data && zone_is("out", "c.test.").data);
    }
    CHECK(logged("ctrl.link.broken") == sizeof(WHY) / sizeof(WHY[0]));
    /* frames of an object that has had its DONE, and of a sub that is gone, are no error */
    new_ctrl();
    csub_t *const s = sub_named("one");
    UNTIL(s->states == 1);
    root(s);
    UNTIL(in_force(s));
    go(60);
    data(999999, (const uint8_t *)"late", 4);
    end(999999, CTL_KCA_OK);
    const uint32_t gone = sub_named("two")->num;
    conf(RC "view \"in\" { match-clients { 192.0.2.0/24; }; replicate \"one\" { " UP " }; };\nview \"out\" { match-clients { any; }; zone \"x.test\" { type master; }; };\n");
    UNTIL(D.nsub == 1);
    uint8_t id[48] = { 1 };
    FRAME(ctl_kca_put_begin(f_, 1000000, gone, 0, CTL_KCA_ROOT, NULL, id, NULL, 0));
    data(1000000, id, 48);
    end(1000000, CTL_KCA_OK);
    FRAME(ctl_kca_put_fresh(f_, gone, id, 0));
    FRAME(ctl_kca_put_not_there(f_, 5, gone));
    go(100);
    CHECK(!g_ended && !zone_is("out", "c.test.").in && zone_is("in", "b.test.").data && logged("ctrl.link.broken") == sizeof(WHY) / sizeof(WHY[0]));
}

/* Every allocation fails once: nothing goes that shall stay, and in the end everything is there */
static void memory(void) {
    csub_t *const s = sub_named("one");
    char n[40];
    for (int i = 1; i < 60; i++) {
        for (int k = 0; k < 3; k++) {
            snprintf(n, sizeof(n), "%d.mem%d.test.", k, i);
            has(&U[0], n, 1, 1, NULL);
            snprintf(n, sizeof(n), "%d.mem%d.test.", k, i - 1);
            if (i > 1) has_not(&U[0], n);
        }
        manifest(&U[0]);
        atomic_store(&t_no_memory, i);
        go(1);
        if (s->token) UNTIL(!s->token);
        root(s);
        for (int k = 0; k < 400 && !in_force(s); k++) {
            (void)frame(5);
            (void)serve_one(s);
            CHECK(zone_is("in", "b.test.").data);
            if (!s->token && !s->nwant && k % 40 == 39 && !in_force(s)) root(s);      /* (a root that found no memory is brought again) */
        }
        UNTIL(in_force(s));
        for (int k = 0; k < 3; k++) {
            snprintf(n, sizeof(n), "%d.mem%d.test.", k, i);
            UNTIL(zone_is("in", n).data);
            snprintf(n, sizeof(n), "%d.mem%d.test.", k, i - 1);
            CHECK(!zone_is("in", n).in);
        }
        atomic_store(&t_no_memory, 0);
    }
    CHECK(logged("out of memory for what feeds of other servers have") > 5);
}

/* Zones of the database and members of catalogs beside a feed.  The database has its name as soon as it can answer, and the other one is there until then; a feed and a catalog leave it to who came first */
static void db_zone_at(const char *name, uint32_t serial, bool alone) {      /* alone: no zone { } hides it */
    zone_db_entry_t *const e = create_new_zone_entry(name, VIEW);
    zone_config_t *const dc = db_zone_config_new(name, NULL);
    zone_image_t *const img = image_of(name, serial, 1);
    zone_version_t *const v = zone_version_new_ext(img, dns_alloc_size(img, img->total_size), NULL, NULL);
    CHECK(e && dc && v);
    e->source = ZONE_SRC_DB;
    e->kind = ZONE_KIND_PRIMARY;
    atomic_store(&e->dbcfg, dc);
    atomic_store(&e->serial, serial);
    zone_install_version(e, v, NULL, true);
    const uint8_t dg[32] = { (uint8_t)serial, 1 };
    bool sh = true;
    CHECK(dbreg_commit(VIEW, name, e, true, 77, serial, dg, &sh) == 0 && !(alone && sh));
}
static void db_zone(const char *name, uint32_t serial) { db_zone_at(name, serial, true); }
static void db_gone(const char *name) {
    CHECK(dbreg_delete(VIEW, name, 77) == 1);
    usleep(30000);                               /* (the thread looks before the delta, too) */
    CHECK(snapshot_apply_db_delta() >= 0);
}
static bool of_db(const char *zone, uint32_t serial) {
    const is_t z = zone_is(VIEW, zone);
    CHECK(z.in && z.data);                       /* at every moment */
    return z.source == ZONE_SRC_DB && z.serial == serial;
}
static bool hidden(const char *zone) {
    dbreg_info_t i;
    return dbreg_find_info(VIEW, zone, &i, 1) == 1 && i.shadowed;
}
static bool member(const char *zone) { return zone_is(VIEW, zone).source == ZONE_SRC_CATALOG; }
static void databases(void) {
    char path[200];
    t_template(path, sizeof(path), "repl_sub_cat");
    const int fd = mkstemp(path);
    const char *const cat = "$ORIGIN cat.test.\n$TTL 300\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\nns IN A 192.0.2.9\nversion IN TXT \"2\"\nuid1.zones IN PTR m1.test.\nuid2.zones IN PTR m2.test.\n";
    CHECK(fd >= 0 && write(fd, cat, strlen(cat)) == (ssize_t)strlen(cat) && close(fd) == 0);
    for (int i = 0; i < U[0].n; i++) U[0].z[i].in = false;
    conf(RC "replicate \"db\" { " UP " };");
    csub_t *s = NULL;
    UNTIL(D.nsub == 1 && (s = sub_named("db")));
    s->from = &U[0];
    has(&U[0], "db1.test.", 1, 1, NULL);
    has(&U[0], "db2.test.", 2, 1, NULL);
    has(&U[0], "m1.test.", 3, 1, NULL);
    uz(&U[0], "lost2.test.")->in = true;         /* (without data) */
    manifest(&U[0]);
    root(s);
    UNTIL(served("db1.test.", 1) && served("db2.test.", 2) && served("m1.test.", 3) && zone_is(VIEW, "lost2.test.").in);
    zone_lookup_result_t lr = { 0 };
    zone_db_snapshot_t *const snap = acquire_retained_zone_snapshot();
    CHECK(lookup_zone_across_views(snap, acquire_config_snapshot(), "db1.test.", NULL, &lr) == 1 && lr.entry && lr.entry->source == ZONE_SRC_REPLICA && !lr.zcfg);
    release_zone_snapshot(snap);
    for (int round = 0; round < 6; round++) {    /* it comes, by itself or with a reload directly after it, has a new version, and goes */
        db_zone("db1.test.", 900);
        if (round % 2) conf(RC "replicate \"db\" { " UP " };");
        UNTIL(of_db("db1.test.", 900) && !hidden("db1.test."));
        CHECK(snapshot_apply_db_delta() >= 0 && of_db("db1.test.", 900));
        go(30);
        CHECK(of_db("db1.test.", 900) && served("db2.test.", 2));
        db_gone("db1.test.");
        UNTIL(served("db1.test.", 1));
    }
    const unsigned said = logged("zone db1.test. (view '" VIEW "') is served from the DB: the zone of another server's feed is gone");
    CHECK(said >= 3 && said <= 6);               /* (at a reload the rebuild says it, unless the thread was first) */
    /* the database has the name and no version that it can serve: what answers stays, what does not goes */
    CHECK(dbreg_reject(VIEW, "db2.test.", 77, "test") && dbreg_reject(VIEW, "lost2.test.", 77, "test"));
    has(&U[0], "db1.test.", 5, 1, NULL);
    manifest(&U[0]);
    root(s);
    UNTIL(served("db1.test.", 5) && !zone_is(VIEW, "lost2.test.").in);
    CHECK(hidden("db2.test.") && !hidden("lost2.test."));
    conf(RC "replicate \"db\" { " UP " };");
    go(60);
    CHECK(served("db2.test.", 2) && !zone_is(VIEW, "lost2.test.").in);
    db_zone("db2.test.", 901);
    UNTIL(of_db("db2.test.", 901));
    db_gone("db2.test.");
    db_gone("lost2.test.");
    UNTIL(served("db2.test.", 2) && zone_is(VIEW, "lost2.test.").in);
    /* a catalog that lists what a feed has */
    #define CAT RC "replicate \"db\" { " UP " };\nzone \"cat.test\" { type master; file \"%s\"; catalog-zone yes; };"
    conf(CAT, path);
    go(60);
    CHECK(served("m1.test.", 3) && member("m2.test.") && logged("lists member 'm1.test.', which is a zone of another server's feed") > 0);
    has_not(&U[0], "m1.test.");
    has(&U[0], "m2.test.", 4, 1, NULL);
    manifest(&U[0]);
    root(s);
    UNTIL(in_force(s) && atomic_load(&g_catalog_recheck));
    CHECK(!zone_is(VIEW, "m1.test.").in);
    catalog_recheck_tick();
    CHECK(member("m1.test.") && member("m2.test."));
    /* and a feed that lists what a catalog has: when the catalog lets it go, the feed has it, and keeps it when the catalog wants it back */
    UNTIL(logged("m2.test. of feed 'db' (view '" VIEW "'), which a catalog zone has") == 1);
    const server_config_t *const cfg = acquire_config_snapshot();
    zone_db_snapshot_t *const held = acquire_retained_zone_snapshot();
    zone_db_entry_t *const ce = snapshot_get_zone_in_view(held, VIEW, "cat.test.");
    const zone_config_t *const cz = find_zone_config_in_view((server_config_t *)cfg, VIEW, "cat.test.");
    catalog_member_id_t *const one = calloc(1, sizeof(*one));
    CHECK(ce && cz && one);
    snprintf(one->unique_id, sizeof(one->unique_id), "uid1");
    snprintf(one->domain, sizeof(one->domain), "m1.test.");
    CHECK(rebuild_zone_db_snapshot(NULL, VIEW, ce, cz, one, 1) != NULL);
    UNTIL(served("m2.test.", 4));
    catalog_process_membership(ce, cz, VIEW);
    release_zone_snapshot(held);
    go(60);
    CHECK(served("m2.test.", 4) && member("m1.test."));
    /* the feed's statement goes: the catalog has its member after the next tick */
    conf(RC "zone \"cat.test\" { type master; file \"%s\"; catalog-zone yes; };", path);
    CHECK(!served("m2.test.", 4));
    catalog_recheck_tick();
    CHECK(member("m2.test.") && member("m1.test."));
    UNTIL(D.nsub == 0);
    unlink(path);
    dbreg_reset();
}

/* A zone { } goes from a configuration that takes feeds: its data stays, with the settings that it had, until a feed brings it or all have said that they do not have it */
#define HCONF RC "replicate \"db\" { " UP " };\n"
static bool asks(const char *zone, const char *client) {
    rcu_aux_read_lock();
    zone_db_entry_t *const e = snapshot_get_zone_in_view(acquire_zone_snapshot(), VIEW, zone);
    const zone_config_t *const c = e ? zone_entry_config(acquire_config_snapshot(), e) : NULL;
    const bool ok = e && query_acl_permits_sa(acquire_config_snapshot(), c, VIEW, client, NULL, NULL, NULL);
    CHECK(!e || e->source != ZONE_SRC_REPLICA || !c || strcmp(c->type, "slave") == 0);
    rcu_aux_read_unlock();
    return ok;
}
static uint64_t transfer_rules(const char *zone) {
    rcu_aux_read_lock();
    const zone_db_entry_t *const e = snapshot_get_zone_in_view(acquire_zone_snapshot(), VIEW, zone);
    const uint64_t h = e ? ixfr_rules_of(acquire_config_snapshot(), e) : 0;
    rcu_aux_read_unlock();
    return h;
}
static bool zone_feed_is(const char *zone, const char *feed) {
    rcu_aux_read_lock();
    const zone_db_entry_t *const e = snapshot_get_zone_in_view(acquire_zone_snapshot(), VIEW, zone);
    const char *const f = e ? atomic_load(&zone_xr(e)->replica_feed) : NULL;
    const bool is = f && strcmp(f, feed) == 0;
    rcu_aux_read_unlock();
    return is;
}
static void without_other(void) { conf(HCONF); }
#define Z4 "zone \"h%d.test\" { type master; file \"%s\"; allow-query { 192.0.2.0/24; }; };\n"
static const char *g_between;
static void block_between(void) {
    reload(HCONF Z4, 1, g_between);
    reload(HCONF);
    look_on();
}
static void held_over(void) {
    char path[200];
    t_template(path, sizeof(path), "repl_sub_held");
    const int fd = mkstemp(path);
    const char *const text = "$TTL 300\n@ IN SOA ns h 77 3600 600 86400 60\n@ IN NS ns\nns IN A 192.0.2.9\n";
    CHECK(fd >= 0 && write(fd, text, strlen(text)) == (ssize_t)strlen(text) && close(fd) == 0);
    for (int i = 0; i < U[0].n; i++) U[0].z[i].in = false;
    conf(HCONF Z4 Z4 Z4, 1, path, 2, path, 3, path);
    csub_t *s = NULL;
    UNTIL(D.nsub == 1 && (s = sub_named("db")));
    s->from = &U[0];
    has(&U[0], "h1.test.", 80, 1, NULL);
    manifest(&U[0]);
    root(s);
    UNTIL(in_force(s) && zone_is(VIEW, "h1.test.").data && zone_is(VIEW, "h1.test.").source == ZONE_SRC_CONFIG);
    CHECK(asks("h1.test.", "192.0.2.5") && !asks("h1.test.", "198.51.100.5"));
    g_mode = HOLD;
    conf(HCONF);
    for (int round = 0; round < 2; round++) {    /* (the second time a reload that has nothing to do with it) */
        for (int i = 1; i <= 3; i++) {
            char n[40];
            snprintf(n, sizeof(n), "h%d.test.", i);
            const is_t z = zone_is(VIEW, n);
            CHECK(served(n, 77) && z.expire == 86400 && time(NULL) - z.ok < 20 && asks(n, "192.0.2.5") && !asks(n, "198.51.100.5"));
        }
        const uint64_t id = zone_is(VIEW, "h2.test.").id;
        char b[600];
        rcu_aux_read_lock();
        zone_db_entry_t *const e = snapshot_get_zone_in_view(acquire_zone_snapshot(), VIEW, "h2.test.");
        CHECK(repl_sub_zonestatus(e, b, sizeof(b)) && strcmp(b, "Feed: none, it was a zone of karidns.conf\n") == 0);
        CHECK(xfr_store_zonestatus(e, acquire_config_snapshot(), b, sizeof(b)) && strstr(b, "\nHeld-over: since 20") && strstr(b, "Expires: 20"));
        rcu_aux_read_unlock();
        gc_snapshot_wait_idle();                 /* (the entries of before are gone, but for what is still borrowed) */
        zone_retire_process(true);
        go(100);
        if (round == 0) conf(HCONF);
        CHECK(zone_is(VIEW, "h2.test.").id == id);
    }
    /* the feed has the first one: at once its own, and the data when it comes */
    const uint64_t id = zone_is(VIEW, "h1.test.").id;
    UNTIL(s->nwant == 1);
    CHECK(served("h1.test.", 77));
    g_mode = SERVE;
    UNTIL(served("h1.test.", 80));
    CHECK(zone_is(VIEW, "h1.test.").id == id && asks("h1.test.", "198.51.100.5"));
    /* the feed lists the others too, without data yet.  They are its zones now, with the settings that they had: also after a reload that finds every zone as it was */
    uz(&U[0], "h2.test.")->in = uz(&U[0], "h3.test.")->in = true;
    manifest(&U[0]);
    root(s);
    UNTIL(in_force(s) && zone_feed_is("h2.test.", "db") && zone_feed_is("h3.test.", "db"));
    CHECK(!asks("h2.test.", "198.51.100.5"));
    conf(HCONF);
    go(60);
    CHECK(served("h2.test.", 77) && asks("h2.test.", "192.0.2.5") && !asks("h2.test.", "198.51.100.5") && !asks("h3.test.", "198.51.100.5"));
    /* what a reload says of the zones of a feed holds with it, not at the next tick: what the block of the feed says, laid under what came with the zone */
    const uint64_t rules = transfer_rules("h1.test.");
    conf(RC "replicate \"db\" { allow-transfer { 192.0.2.77; }; " UP " };\n");
    CHECK(rules && transfer_rules("h1.test.") != rules);
    conf(HCONF);
    CHECK(transfer_rules("h1.test.") == rules);
    /* a feed that goes from the configuration while the first version of a zone is installed: nobody knows any more who may transfer that zone, so nobody may */
    conf(RC "replicate \"db\" { " UP " };\nreplicate \"other\" { allow-transfer { 192.0.2.77; }; " UP " };\n");
    UNTIL(D.nsub == 2);
    csub_t *const o = sub_named("other");
    has(&U[1], "race.test.", 1, 1, "allow-transfer { any; };\n");
    for (int i = 0; i < U[1].n; i++) U[1].z[i].in = strcmp(U[1].z[i].name, "race.test.") == 0;
    manifest(&U[1]);
    o->from = &U[1];
    atomic_store(&t_meanwhile, without_other);
    root(o);
    UNTIL(served("race.test.", 1));
    CHECK(atomic_load(&t_meanwhile) == NULL && zone_is(VIEW, "race.test.").none);
    UNTIL(D.nsub == 1);
    s = sub_named("db");
    has_not(&U[0], "h2.test.");
    has_not(&U[0], "h3.test.");
    /* one comes back into the configuration, and the last one goes when the feed has spoken */
    conf(HCONF Z4, 3, path);
    CHECK(zone_is(VIEW, "h3.test.").source == ZONE_SRC_CONFIG && served("h2.test.", 77));
    go(100);
    CHECK(served("h2.test.", 77));
    manifest(&U[0]);
    root(s);
    UNTIL(!zone_is(VIEW, "h2.test.").in);
    /* a zone { } of a name that a feed has comes and goes before the thread has looked: it is held over as any other, and the feed has its zone again.  And the same with a zone that is held over already: that begins anew */
    for (int round = 0; round < 3; round++) {
        reload(HCONF Z4, 1, path);
        reload(HCONF);
        look_on();
        CHECK(served("h1.test.", 77) && !asks("h1.test.", "198.51.100.5"));
        UNTIL(served("h1.test.", 80));
        CHECK(asks("h1.test.", "198.51.100.5") && zone_feed_is("h1.test.", "db"));
    }
    /* ... and both while the thread is at work, between the change of the snapshot and its own table */
    g_between = path;
    has(&U[0], "new.test.", 1, 1, NULL);
    manifest(&U[0]);
    atomic_store(&t_applied, block_between);
    root(s);
    UNTIL(served("new.test.", 1) && atomic_load(&t_applied) == NULL);
    UNTIL(served("h1.test.", 80));
    has_not(&U[0], "new.test.");
    /* ... and the feed goes in the same moment: what was known of its zone is not taken for the content of the other entry when the feed is back */
    reload(RC "replicate \"db\" { " UP " };\nreplicate \"other\" { " UP " };\n" Z4, 1, path);
    reload(RC "replicate \"other\" { " UP " };\n");
    look_on();
    UNTIL(D.nsub == 1 && sub_named("other"));
    go(60);
    CHECK(served("h1.test.", 77) && !asks("h1.test.", "198.51.100.5"));
    conf(HCONF);
    UNTIL(D.nsub == 1 && (s = sub_named("db")));
    s->from = &U[0];
    root(s);
    UNTIL(served("h1.test.", 80));
    has_not(&U[0], "h1.test.");
    manifest(&U[0]);
    root(s);
    UNTIL(in_force(s) && !zone_is(VIEW, "h1.test.").in);
    conf(HCONF Z4, 1, path);
    go(60);
    conf(HCONF);
    go(60);
    CHECK(served("h1.test.", 77));
    atomic_store(&t_wait, true);                 /* (it stays when its feeds have spoken, for as long as no snapshot can be changed) */
    fresh(s);
    const unsigned waited = atomic_load(&t_waited);
    UNTIL(atomic_load(&t_waited) > waited);
    reload(HCONF Z4, 1, path);
    reload(HCONF);
    look_on();
    atomic_store(&t_wait, false);
    go(100);
    CHECK(served("h1.test.", 77));
    fresh(s);
    UNTIL(!zone_is(VIEW, "h1.test.").in);
    /* the feed itself goes and comes back before the thread has looked: its zones come again */
    has(&U[0], "h1.test.", 80, 1, NULL);
    manifest(&U[0]);
    root(s);
    UNTIL(served("h1.test.", 80));
    reload(RC "replicate \"db2\" { " UP " };\n");
    reload(RC);
    reload(HCONF);
    look_on();
    UNTIL(D.nsub == 1 && (s = sub_named("db"))->from && served("h1.test.", 80) && zone_feed_is("h1.test.", "db"));
    /* without a feed nothing is held over */
    conf(RC);
    CHECK(!zone_is(VIEW, "h3.test.").in && !zone_is(VIEW, "h1.test.").in);
    unlink(path);
}

/* --- the stored copies: lives of a server on one store, each a process that ends without a word (as with kill -9); the next one is the restart ----------------------------- */
static char t_dir[200];
#define RS "options { remote-control { listen-on { 192.0.2.1; }; user \"p3\"; tx-user \"p4\"; }; zone-store \"%s\"; };\n"
#define ONE "replicate \"one\" { " UP " };\n"
static void life(const char *conf) {
    static server_config_t c;
    char text[4096], msg[1024];
    int lvl = 0;
    snprintf(text, sizeof(text), conf, t_dir);
    CHECK(parse_named_conf(text, &c) == 0);
    c.generation = ++g_gen;
    atomic_store(&g_config_db.active, &c);
    xfr_store_want(db_store_wanted(&c));
    CHECK(rebuild_zone_db_from_config(&c, false) >= 0);
    CHECK(db_store_frontend_open_cfg(&c, false, (uid_t)-1, (gid_t)-1, msg, sizeof(msg), &lvl) && db_store_start(&c));
    repl_sub_prepare();
    repl_sub_config();
    xfr_store_wait_start(5000);
    atomic_store(&g_privilege_drop_complete, true);
}
static csub_t *upstream(void) {                  /* karidns-ctrl comes, with the first upstream */
    hello();
    UNTIL(D.lists == 1 && D.nsub == 1);
    D.s[0].from = &U[0];
    return &D.s[0];
}
static bool copy_of(const char *zone, xfr_repl_copy_t *c) {
    rcu_aux_read_lock();
    zone_db_entry_t *const e = snapshot_get_zone_in_view(acquire_zone_snapshot(), VIEW, zone);
    rcu_aux_read_unlock();                       /* (nothing lets it go here but the test) */
    memset(c, 0, sizeof(*c));
    return e && xfr_store_replica_look(e, c);
}
static bool stored(const char *zone, uint32_t serial, bool still) {
    xfr_repl_copy_t c;
    return copy_of(zone, &c) && c.image && c.mine && c.serial == serial && c.still == still;
}
static unsigned records(char kind) {             /* of the store: 'r' copies, 's' feeds */
    store_t *const st = db_store_handle();
    unsigned n = 0;
    uint32_t cur = 0;
    store_zone_t z;
    store_read_lock();
    for (int r; (r = store_iter(st, &cur, &z)) != 0;) if (r == 1 && z.view == xfr_store_vid() && z.name[8] == kind) { n++; }
    store_read_unlock();
    return n;
}
/* a time that went through a moment and back: seconds are rounded so that nothing gets younger */
static bool at_time(time_t is, time_t t) { return is <= t && is >= t - 4; }
static time_t sub_time(const char *feed) {
    xfr_state_t s = { 0 };
    char k[XFR_KEY_MAX + 1];
    const int kl = xfr_key_make(VIEW, XFR_K_REPL_SUB, feed, k, sizeof(k));
    store_zone_t z;
    store_read_lock();
    const uint32_t zid = store_find(db_store_handle(), (uint16_t)xfr_store_vid(), k, (size_t)kl);
    if (zid != STORE_NONE && store_zone_get(db_store_handle(), zid, &z) == 0) CHECK(xfr_state_decode(z.digest, sizeof(z.digest), &s) == 0);
    store_read_unlock();
    return (time_t)s.last_ok;
}

static void life_first(void) {                   /* three zones come, are stored, and the time of the feed too; the ends of what can go wrong with a write */
    life(RS ONE);
    CHECK(xfr_store_active() && records('r') == 0);
    csub_t *const s = upstream();
    root(s);
    UNTIL(served("a.test.", 5) && served("b.test.", 1) && served("c.test.", 1));
    UNTIL(stored("a.test.", 5, false) && stored("b.test.", 1, false) && stored("c.test.", 1, false) && sub_time("one") > 0 && records('r') == 3 && records('s') == 1);
    /* a new version whose write finds no room: the old copy stands still at the time when its version was the confirmed one, and the feed gets its new time all the same */
    set_ok("b.test.", 5000);
    atomic_store(&xfr_store_test_put_fail, 1000000);
    has(&U[0], "b.test.", 2, 100, NULL);
    manifest(&U[0]);
    root(s);
    UNTIL(served("b.test.", 2) && stored("b.test.", 1, true));
    xfr_repl_copy_t c;
    CHECK(copy_of("b.test.", &c) && c.last_ok == 5000);
    const time_t t = sub_time("one");
    usleep(2200000);                             /* (the record has seconds, rounded) */
    fresh(s);
    UNTIL(sub_time("one") > t);
    /* a zone that goes, and the delete fails: it is gone here, and its copy with the next pass */
    atomic_store(&xfr_store_test_del_fail, 1);
    has_not(&U[0], "c.test.");
    manifest(&U[0]);
    root(s);
    UNTIL(!zone_is(VIEW, "c.test.").in);
    UNTIL(records('r') == 2 && atomic_load(&xfr_store_test_del_fail) == 0);
}
static ctl_when_t confirmed_at(const char *zone) {
    rcu_aux_read_lock();
    const zone_db_entry_t *const e = snapshot_get_zone_in_view(acquire_zone_snapshot(), VIEW, zone);
    const ctl_when_t t = e ? atomic_load(&zone_xr(e)->replica_confirmed) : 0;
    rcu_aux_read_unlock();
    return t;
}
static void life_second(void) {                  /* without an upstream: what was stored answers, the old b with its own time, a with that of the feed.  Then the upstream is back: only b is fetched */
    life(RS ONE);
    CHECK(served("a.test.", 5) && served("b.test.", 1) && !zone_is(VIEW, "c.test.").in);
    CHECK(zone_is(VIEW, "b.test.").ok == 5000 && zone_is(VIEW, "a.test.").ok == sub_time("one") && zone_is(VIEW, "a.test.").none);
    UNTIL(confirmed_at("a.test.") != 0 && confirmed_at("b.test.") != 0);      /* (a relay gives them on with their times, before anything new has come) */
    CHECK(ctl_when_after(confirmed_at("a.test."), confirmed_at("b.test."), 0));
    csub_t *const s = upstream();
    *uz(&U[0], "b.test.") = *uz(&U[1], "b.test.");
    has_not(&U[0], "c.test.");
    manifest(&U[0]);
    g_diff = DIFF;                               /* (from the version of the stored copy) */
    root(s);
    UNTIL(in_force(s) && served("b.test.", 3));
    go(60);
    CHECK(g_diffs == 1 && D.zone_needs == 1 && served("a.test.", 5) && !zone_is(VIEW, "b.test.").none);
    UNTIL(stored("b.test.", 3, false));
    /* the upstream has a new version of a, and it does not come: what is there stands still.  And no room for its settings: the next life has none */
    has(&U[0], "a.test.", 6, 1, NULL);
    db_store_test_rx_cap_ids = 0;
    *uz(&U[0], "d.test.") = *uz(&U[1], "d.test.");
    manifest(&U[0]);
    g_mode = NOT_THERE;
    g_only = "a.test.";
    root(s);
    UNTIL(served("d.test.", 1) && stored("d.test.", 1, false) && stored("a.test.", 5, true));
    CHECK(!zone_is(VIEW, "d.test.").none);
}
static void life_third(void) {                   /* no memory for one of the copies; settings that are lost; the feed has another name in the configuration, so nobody has the zones, and they are held over */
    atomic_store(&xfr_store_test_read_enomem, "b.test.");
    life(RS "replicate \"two\" { " UP " };\n");
    CHECK(served("a.test.", 5) && served("d.test.", 1) && zone_is(VIEW, "d.test.").none);
    const is_t b = zone_is(VIEW, "b.test.");
    CHECK(b.in && !b.data);
    atomic_store(&xfr_store_test_read_enomem, NULL);
    UNTIL(served("b.test.", 3));
    CHECK(zone_is(VIEW, "b.test.").none);        /* (what the allow-transfer of the `replicate` said that is gone is not known any more) */
    csub_t *const s = upstream();
    go(400);
    CHECK(served("a.test.", 5) && served("b.test.", 3) && records('r') == 3 && records('s') == 1);
    /* the other feed has b and d, as they are; d is fetched for its settings, b is not.  a goes when it has spoken after the hold began */
    U[0].n = 0;
    has(&U[0], "x.test.", 1, 1, NULL);
    for (int i = 0; i < U[1].n; i++) U[0].z[U[0].n++] = U[1].z[i];
    manifest(&U[0]);
    root(s);
    UNTIL(in_force(s) && served("x.test.", 1) && !zone_is(VIEW, "a.test.").in && served("b.test.", 3) && served("d.test.", 1) && !zone_is(VIEW, "d.test.").none);
    go(60);
    rcu_aux_read_lock();
    zone_rx_settings_refresh(snapshot_get_zone_in_view(acquire_zone_snapshot(), VIEW, "b.test."), acquire_config_snapshot());      /* (as the tick does) */
    rcu_aux_read_unlock();
    CHECK(D.zone_needs == 2 && !zone_is(VIEW, "b.test.").none);
    UNTIL(stored("b.test.", 3, false) && stored("d.test.", 1, false) && stored("x.test.", 1, false) && records('r') == 3 && records('s') == 1 && sub_time("two") > 0 && sub_time("one") == 0);
}
static void life_held(void) {                    /* a zone { } goes, and a feed lists its name without data: the zone stays, and nothing of it is written, because its allow-query would not be */
    char c[1000];
    snprintf(c, sizeof(c), RS "replicate \"two\" { " UP " };\nzone \"h.test\" { type master; file \"%s\"; allow-query { 192.0.2.0/24; }; };\n", "%s", t_file);
    life(c);
    csub_t *const s = upstream();
    CHECK(zone_is(VIEW, "h.test.").source == ZONE_SRC_CONFIG);
    conf(RS "replicate \"two\" { " UP " };\n", t_dir);
    CHECK(served("h.test.", 77));
    U[0].n = 0;
    uz(&U[0], "h.test.")->in = true;
    U[0].z[0].there = false;                     /* (the place had another zone) */
    manifest(&U[0]);
    root(s);
    UNTIL(in_force(s) && zone_feed_is("h.test.", "two") && records('r') == 0);      /* (the copies of the life before go once the checkpoint of the start is over) */
    go(700);
    CHECK(served("h.test.", 77) && !asks("h.test.", "198.51.100.5") && records('r') == 0);
}
static void life_not_held(void) {
    life(RS "replicate \"two\" { " UP " };\n");
    CHECK(!zone_is(VIEW, "h.test.").in);
    /* a manifest without w2 cannot come into force for a while, and is not the present one any more after that: the copy of w2, which was deleted before, is back at once and not with the next pass */
    csub_t *const s = upstream();
    U[0].n = 0;
    has(&U[0], "w1.test.", 1, 1, NULL);
    has(&U[0], "w2.test.", 1, 1, NULL);
    manifest(&U[0]);
    root(s);
    UNTIL(stored("w1.test.", 1, false) && stored("w2.test.", 1, false));
    atomic_store(&t_pass, 60000);
    go(700);
    atomic_store(&t_wait, true);
    has_not(&U[0], "w2.test.");
    manifest(&U[0]);
    root(s);
    UNTIL(atomic_load(&t_waited) > 0);
    uz(&U[0], "w2.test.")->in = true;
    manifest(&U[0]);
    root(s);
    UNTIL(stored("w1.test.", 1, false) && stored("w2.test.", 1, false));
    go(100);
    CHECK(stored("w2.test.", 1, false) && served("w2.test.", 1));
    atomic_store(&t_wait, false);
    has(&U[0], "w3.test.", 1, 1, NULL);          /* a zone that comes has its copy at once too */
    manifest(&U[0]);
    root(s);
    UNTIL(served("w3.test.", 1));
    go(500);
    CHECK(stored("w3.test.", 1, false));
    /* the clock of the wall was wrong for a while, and is set back: the record of the feed follows it, else the zones would never expire after a restart */
    atomic_store(&t_pass, 100);
    const time_t right = time(NULL);
    for (int i = 0; i < 2; i++) {
        atomic_store(&t_now, i ? right : right + 30 * 86400);
        fresh(s);
        has(&U[0], "w1.test.", 2 + (uint32_t)i, 1, NULL);
        manifest(&U[0]);
        root(s);                                 /* (which asks for a pass) */
        UNTIL(at_time(sub_time("two"), atomic_load(&t_now)));
    }
}
static void life_local(void) {                   /* the configuration has one of the names now: its copy goes */
    life(RS "replicate \"two\" { " UP " };\nzone \"b.test\" { type master; };\n");
    CHECK(zone_is(VIEW, "b.test.").source == ZONE_SRC_CONFIG && served("x.test.", 1) && served("d.test.", 1));
    UNTIL(records('r') == 2 && records('s') == 1);
    conf(RS "replicate \"two\" { " UP " };\nzone \"b.test\" { type master; };\nzone \"d.test\" { type master; };\n", t_dir);
    UNTIL(records('r') == 1);
    CHECK(served("x.test.", 1));
}
static void life_damaged(void) {                 /* the store has found a copy damaged: the zone is there without data, and is fetched */
    life(RS "replicate \"two\" { " UP " };\n");
    CHECK(served("x.test.", 1));
    const store_meta_t m = { .flags = STORE_F_XFR, .serial = 1 };
    store_meta_t k = m;
    xfr_state_t s = { .kind = XFR_K_REPLICA, .identity = xfr_identity(XFR_K_REPLICA, "x.test.", VIEW, "two", 0), .last_ok = 1000 };
    xfr_state_encode(&s, k.digest);
    char key[XFR_KEY_MAX + 1];
    const int kl = xfr_key_make(VIEW, XFR_K_REPLICA, "x.test.", key, sizeof(key));
    CHECK(store_set_known(db_store_handle(), (uint16_t)xfr_store_vid(), key, (size_t)kl, &k, NULL) == 0);
    UNTIL(stored("x.test.", 1, false) || stored("x.test.", 1, true));      /* (the pass sees that the image is gone) */
    CHECK(store_set_known(db_store_handle(), (uint16_t)xfr_store_vid(), key, (size_t)kl, &k, NULL) == 0);
}
static void life_known(void) {
    life(RS "replicate \"two\" { " UP " };\n");
    const is_t x = zone_is(VIEW, "x.test.");
    if (x.data) return;                          /* (the pass was faster than the end of the last life) */
    CHECK(x.in);
    csub_t *const s = upstream();
    U[0].n = 0;
    has(&U[0], "x.test.", 1, 1, NULL);
    manifest(&U[0]);
    root(s);
    UNTIL(served("x.test.", 1) && (stored("x.test.", 1, false) || stored("x.test.", 1, true)));
}
/* A copy that is no use at all, found while the checkpoint of the start runs: the store cannot be told yet, and the copy is not read again and again until it is */
static _Atomic bool t_start_hold;
static void t_start_held(store_t *s, int step) {
    (void)s;
    for (int i = 0; step == 1 && atomic_load(&t_start_hold) && i < 60000; i++) usleep(1000);
}
static void life_bad_copy(void) {
    life(RS "replicate \"two\" { " UP " };\n");
    for (int i = 0; i < 6000 && store_start_pending(db_store_handle()); i++) usleep(10000);
    UNTIL(served("x.test.", 1) && (stored("x.test.", 1, false) || stored("x.test.", 1, true)));
    store_t *const st = db_store_handle();
    char key[XFR_KEY_MAX + 1];
    const int kl = xfr_key_make(VIEW, XFR_K_REPLICA, "x.test.", key, sizeof(key));
    store_zone_t z;
    store_read_lock();
    const uint32_t zid = store_find(st, (uint16_t)xfr_store_vid(), key, (size_t)kl);
    CHECK(zid != STORE_NONE && store_zone_get(st, zid, &z) == 0);
    store_read_unlock();
    /* (an octet of the image, in its segment: a record that says something else is put right by the pass of the feeds, which runs beside this) */
    char p[400];
    snprintf(p, sizeof(p), "%s/seg.%llu", t_dir, (unsigned long long)(z.loc >> 36));
    const int fd = open(p, O_RDWR);
    const off_t at = (off_t)((z.loc & ((1ull << 36) - 1)) * 64) + 64 + (((off_t)z.klen + 15) & ~(off_t)15) + 40;
    uint8_t b = 0;
    CHECK(fd >= 0 && pread(fd, &b, 1, at) == 1);
    b ^= 0x5A;
    CHECK(pwrite(fd, &b, 1, at) == 1);
    close(fd);
}
static void life_bad_copy_held(void) {
    atomic_store(&t_start_hold, true);
    atomic_store(&store_test_start_hook, t_start_held);
    life(RS "replicate \"two\" { " UP " };\n");
    UNTIL(zone_is(VIEW, "x.test.").in && logged("store.damaged") != 0 && xfr_store_test_late() != 0);
    go(700);                                     /* (and from then on not once more) */
    const is_t x = zone_is(VIEW, "x.test.");
    const bool pending = store_start_pending(db_store_handle());
    const unsigned said = logged("store.damaged");
    const size_t late = xfr_store_test_late();
    if (!pending || !x.in || x.data || said != 1 || late != 1) printf("    pending %d; x.test: there %d, data %d, serial %u; store.damaged %u times, %zu waiting\n", pending, x.in, x.data, x.serial, said, late);
    CHECK(pending && x.in && !x.data);
    CHECK(said == 1 && late == 1);
    atomic_store(&t_start_hold, false);
    xfr_repl_copy_t c;
    UNTIL(!store_start_pending(db_store_handle()) && copy_of("x.test.", &c) && !c.image);
}
/* A copy that a start cannot use, because the limits are others now, stays on the disk.  What is said of it has to be true all the same: it is not the version of the feed any more when the feed has said so, and a start
 * that can use it again takes it with the time that it had.  A version that comes takes its place, and with its feed it goes */
#define LIMIT "options { max-records %d; remote-control { listen-on { 192.0.2.1; }; user \"p3\"; tx-user \"p4\"; }; zone-store \"%s\"; };\n"
static void life_limit(int most, const char *rest) {
    char c[1000];
    snprintf(c, sizeof(c), LIMIT "%s", most, "%s", rest);
    life(c);
}
static bool status_has(const char *zone, const char *what) {
    char b[1000];
    rcu_aux_read_lock();
    zone_db_entry_t *const e = snapshot_get_zone_in_view(acquire_zone_snapshot(), VIEW, zone);
    const bool has = e && xfr_store_zonestatus(e, acquire_config_snapshot(), b, sizeof(b)) && strstr(b, what);
    rcu_aux_read_unlock();
    return has;
}
static void life_useful(void) {
    atomic_store(&t_now, 10000);
    life_limit(1000, ONE);
    csub_t *const s = upstream();
    U[0].n = 0;
    has(&U[0], "big.test.", 7, 50, NULL);
    manifest(&U[0]);
    root(s);
    UNTIL(stored("big.test.", 7, false) && at_time(sub_time("one"), 10000) && records('r') == 1);
    CHECK(status_has("big.test.", "Store: copy serial 7") && !status_has("big.test.", "the feed has"));
}
static void life_useless(void) {
    atomic_store(&t_now, 10100);
    life_limit(20, ONE);
    CHECK(zone_is(VIEW, "big.test.").in && !zone_is(VIEW, "big.test.").data && status_has("big.test.", "Store: a copy that could not be used"));
    go(700);                                     /* (it is not tried again and again) */
    CHECK(logged("store.damaged") == 1);
    csub_t *const s = upstream();
    U[0].n = 0;
    has(&U[0], "big.test.", 8, 60, NULL);        /* the feed has another version, which is over the limit too */
    manifest(&U[0]);
    root(s);
    UNTIL(in_force(s) && D.done[CTL_KCA_REFUSED] == 1);
    fresh(s);
    UNTIL(at_time(sub_time("one"), 10100));
    xfr_repl_copy_t c;
    CHECK(copy_of("big.test.", &c) && c.image && c.useless && c.still && c.serial == 7 && at_time(c.last_ok, 10000));
}
static void life_useful_again(void) {
    atomic_store(&t_now, 10200);
    life_limit(1000, ONE);
    CHECK(served("big.test.", 7) && at_time(zone_is(VIEW, "big.test.").ok, 10000) && status_has("big.test.", "the feed has not said yet since the start whether this is its version"));
    csub_t *const s = upstream();
    UNTIL(s->states && about(s->state_age, 100));      /* (no manifest is in force, and what is here is so old) */
    CHECK(s->first_had);
    U[0].n = 0;
    has(&U[0], "big.test.", 9, 70, NULL);
    manifest(&U[0]);
    g_mode = HOLD;
    g_only = "big.test.";
    root(s);
    UNTIL(in_force(s));
    CHECK(status_has("big.test.", ", not the version that the feed has now"));
}
static void life_replaced(void) {
    atomic_store(&t_now, 10300);
    life_limit(20, ONE);
    CHECK(!zone_is(VIEW, "big.test.").data);
    csub_t *const s = upstream();
    U[0].n = 0;
    has(&U[0], "big.test.", 7, 5, NULL);         /* (the serial of the copy, another content) */
    manifest(&U[0]);
    root(s);
    UNTIL(served("big.test.", 7) && stored("big.test.", 7, false) && at_time(sub_time("one"), 10300));
    CHECK(status_has("big.test.", "Store: copy serial 7") && !status_has("big.test.", "the feed has"));
}
static void life_replaced_after(void) {
    atomic_store(&t_now, 10400);
    life_limit(20, ONE);
    CHECK(served("big.test.", 7) && at_time(zone_is(VIEW, "big.test.").ok, 10300) && logged("store.damaged") == 0);
}
static void life_useless_goes(void) {            /* the copy cannot be used, and the feed goes from the configuration: with another feed that does not have the zone, and at once when there is none */
    life_limit(4, "replicate \"two\" { " UP " };\n");
    CHECK(zone_is(VIEW, "big.test.").in && !zone_is(VIEW, "big.test.").data && records('r') == 1);
    csub_t *const s = upstream();
    U[0].n = 0;
    manifest(&U[0]);
    root(s);
    UNTIL(in_force(s) && !zone_is(VIEW, "big.test.").in && records('r') == 0);
}
/* A zone that is older than its feed: its copy has its own time, not that of the feed.  And the times of a clock that was a month too far go away with it, also those on the disk */
static void life_listed(void) {
    life_limit(1000, ONE);
    csub_t *const s = upstream();
    U[0].n = 0;
    g_zone.age = 7000;
    has(&U[0], "l1.test.", 1, 1, NULL);
    has(&U[0], "l2.test.", 1, 1, NULL);
    manifest(&U[0]);
    g_age = CTL_AGE_NONE;
    root(s);
    UNTIL(in_force(s) && served("l1.test.", 1) && served("l2.test.", 1));
    older("l1.test.", 6000);
    CHECK(list_send(s, CTL_KCA_OK) == CTL_KCA_TAKEN);
    fresh(s);
    xfr_repl_copy_t c;
    UNTIL(stored("l1.test.", 1, true) && stored("l2.test.", 1, false) && about(time(NULL) - sub_time("one"), 0) && copy_of("l1.test.", &c) && about(time(NULL) - c.last_ok, 6000));
    const time_t right = time(NULL);
    atomic_store(&t_moved, 2000);
    atomic_store(&t_now, right + 30 * 86400);
    has(&U[0], "l3.test.", 1, 1, NULL);          /* (stored by the wrong clock) */
    manifest(&U[0]);
    root(s);
    UNTIL(served("l3.test.", 1) && stored("l3.test.", 1, false));
    UNTIL(sub_time("one") > right + 86400);
    atomic_store(&t_now, 0);
    UNTIL(sub_time("one") <= time(NULL) && copy_of("l3.test.", &c) && c.last_ok <= time(NULL) && copy_of("l1.test.", &c) && about(time(NULL) - c.last_ok, 6000));
    CHECK(about(is_old("l1.test."), 6000) && about(is_old("l3.test."), 7000));
}
static void life_listed_after(void) {
    life_limit(1000, ONE);
    CHECK(served("l1.test.", 1) && about(is_old("l1.test."), 6000) && about(is_old("l2.test."), 0) && !expired("l3.test."));
    csub_t *const s = upstream();
    U[0].n = 0;                                  /* (the store is as the next life wants it) */
    has(&U[0], "big.test.", 7, 5, NULL);
    manifest(&U[0]);
    root(s);
    UNTIL(in_force(s) && records('r') == 1 && stored("big.test.", 7, false));
}
/* The server ends when a new version is stored and the record of the feed does not know its time yet: never written, or an older one.  The next one is as new as that copy, and says nothing before it knows that */
static void life_ahead(void) {
    life(RS ONE);
    csub_t *const s = upstream();
    U[0].n = 0;
    has(&U[0], "n1.test.", 1, 1, NULL);
    has(&U[0], "n2.test.", 1, 1, NULL);
    manifest(&U[0]);
    atomic_store(&t_no_sub, sub_time("one") == 0);
    g_age = 1000;
    g_zone.age = 1000;
    root(s);
    UNTIL(in_force(s) && stored("n1.test.", 1, false) && stored("n2.test.", 1, false));
    if (!atomic_load(&t_no_sub)) UNTIL(about(time(NULL) - sub_time("one"), 1000));
    atomic_store(&t_no_sub, true);
    g_age = 100;
    g_zone.age = 100;
    has(&U[0], "n1.test.", 2, 1, NULL);
    manifest(&U[0]);
    root(s);
    UNTIL(in_force(s) && stored("n1.test.", 2, false));
}
static void life_ahead_never(void) {             /* (there is no record of the feed at all) */
    life(RS ONE);
    CHECK(sub_time("one") == 0 && served("n1.test.", 2));
    csub_t *const s = upstream();
    UNTIL(s->states);
    CHECK(about(s->first_age, 100));
    s->from = &U[0];                             /* (the record is written now) */
    U[0].n = 0;
    has(&U[0], "n1.test.", 1, 1, NULL);
    g_age = 1000;
    g_zone.age = 1000;
    manifest(&U[0]);
    root(s);
    UNTIL(in_force(s) && stored("n1.test.", 1, false) && about(time(NULL) - sub_time("one"), 1000));
}
static void life_ahead_older(void) {
    hello();                                     /* (it is there from the start, and the thread needs a second try for the zones: it says nothing before that) */
    atomic_store(&t_no_memory, 1);
    life(RS ONE);
    CHECK(about(time(NULL) - sub_time("one"), 1000) && served("n1.test.", 2));
    UNTIL(D.nsub == 1 && D.s[0].states);
    CHECK(atomic_load(&t_no_memory) <= 0 && about(D.s[0].first_age, 100));
}
/* A zone goes with a manifest: the record of the feed has the time of that at once, and not after the next round */
static void life_gone(void) {
    life(RS ONE);
    csub_t *const s = upstream();
    U[0].n = 0;
    has(&U[0], "n1.test.", 1, 1, NULL);
    has(&U[0], "n2.test.", 1, 1, NULL);
    manifest(&U[0]);
    g_age = 1000;
    root(s);
    UNTIL(in_force(s) && about(time(NULL) - sub_time("one"), 1000));
    atomic_store(&t_pass, 3600000);
    go(500);                                     /* (the round that was asked for before) */
    g_age = CTL_AGE_NONE;
    has_not(&U[0], "n2.test.");
    manifest(&U[0]);
    root(s);
    UNTIL(in_force(s) && !zone_is(VIEW, "n2.test.").in);
    go(200);                                     /* (its FRESH takes longer than usual) */
    fresh_age(s, 100);
    UNTIL(about(time(NULL) - sub_time("one"), 100));
}
/* A step that only takes a zone away, and karidns-ctrl starts again: no zone says how far that step was, but what came with the manifest does.  It is no confirmation */
static void life_step(void) {
    life(RS ONE);
    csub_t *s = upstream();
    U[0].n = 0;
    has(&U[0], "n1.test.", 1, 1, NULL);
    has(&U[0], "n2.test.", 1, 1, NULL);
    manifest(&U[0]);
    g_age = g_zone.age = 1000;
    root(s);
    UNTIL(in_force(s) && served("n1.test.", 1) && served("n2.test.", 1) && about(time(NULL) - sub_time("one"), 1000));
    has_not(&U[0], "n2.test.");
    manifest(&U[0]);
    g_age = CTL_AGE_NONE;
    g_manifest.age = 100;
    root(s);
    UNTIL(in_force(s) && !zone_is(VIEW, "n2.test.").in);
    s = upstream();
    UNTIL(s->states);
    CHECK(in_force(s) && about(s->first_age, 100) && about(time(NULL) - sub_time("one"), 1000) && about(time(NULL) - zone_is(VIEW, "n1.test.").ok, 1000));
    s->from = &U[0];
    fresh_age(s, 300);
    UNTIL(about(time(NULL) - sub_time("one"), 300));      /* (only the record has that, not the copy) */
}
/* The server ends directly after a list has come into force, before any FRESH and before the next pass over the copies: the start knows which one that was, and how far it went.  And with the next list of an
 * upstream that is the same one everything goes on */
static void life_ends(void) {
    atomic_store(&t_no_mark, true);              /* (the list comes before the first pass over the copies has ended: their time is in the record only) */
    life(RS ONE);
    for (int i = 0; i < 6000 && store_start_pending(db_store_handle()); i++) usleep(10000);      /* (before that no record is written, and the next start does not know of the list, as in "ahead of its record") */
    csub_t *const s = upstream();
    U[0].n = 0;
    has(&U[0], "n1.test.", 2, 1, NULL);
    manifest(&U[0]);
    g_age = CTL_AGE_NONE;
    g_manifest.age = 50;
    g_mode = HOLD;
    g_only = "n1.test.";
    root(s);
    UNTIL(in_force(s));
}
static void life_had(void) {
    life(RS ONE);
    csub_t *const s = upstream();
    U[0].n = 0;
    has(&U[0], "n1.test.", 2, 1, NULL);
    manifest(&U[0]);
    UNTIL(s->states && s->first_age != CTL_AGE_NONE);
    CHECK(s->first_had && memcmp(s->state, U[0].id, CTL_KCA_HAD) == 0 && ctl_is_zero(s->state + CTL_KCA_HAD, 48 - CTL_KCA_HAD) && about(s->state_age, 50));
    CHECK(served("n1.test.", 1) && about(time(NULL) - zone_is(VIEW, "n1.test.").ok, 300));          /* (the time in the record of the feed is not lost with the new list) */
    g_age = g_zone.age = 50;
    root(s);
    UNTIL(in_force(s) && served("n1.test.", 2));
}
/* A record that was written before it said which list was in force: that is not known then, and the time in it counts as ever */
static void life_before(void) {
    atomic_store(&t_no_list, true);
    life(RS ONE);
    csub_t *const s = upstream();
    U[0].n = 0;
    has(&U[0], "n1.test.", 3, 1, NULL);
    manifest(&U[0]);
    g_age = g_zone.age = 40;
    root(s);
    UNTIL(in_force(s) && stored("n1.test.", 3, false) && about(time(NULL) - sub_time("one"), 40));
}
static void life_not_known(void) {
    life(RS ONE);
    csub_t *const s = upstream();
    UNTIL(s->states && s->first_age != CTL_AGE_NONE);
    CHECK(!s->first_had && ctl_is_zero(s->state, 48) && about(s->first_age, 40) && served("n1.test.", 3));
    U[0].n = 0;
    has(&U[0], "n1.test.", 4, 1, NULL);
    manifest(&U[0]);
    root(s);
    UNTIL(in_force(s) && served("n1.test.", 4));
}
static void life_none(void) {                    /* no feed is taken any more: nothing of them stays in the store */
    life(RS "zone \"s.test\" { type slave; masters { 192.0.2.9; }; };\n");
    UNTIL(records('r') == 0 && records('s') == 0);
    CHECK(!zone_is(VIEW, "x.test.").in);
}
static void stores(void) {
    static const struct { const char *name; void (*fn)(void); } LIFE[] = { { "first", life_first }, { "second", life_second }, { "third", life_third }, { "local", life_local }, { "damaged", life_damaged },
                                                                              { "known", life_known }, { "a bad copy", life_bad_copy }, { "a bad copy, held", life_bad_copy_held }, { "held", life_held }, { "not held", life_not_held },
                                                                              { "none", life_none }, { "listed", life_listed }, { "listed, after that", life_listed_after }, { "useful", life_useful }, { "useless", life_useless }, { "useful again", life_useful_again }, { "replaced", life_replaced },
                                                                              { "after that", life_replaced_after }, { "useless and gone", life_useless_goes }, { "none", life_none }, { "ahead of its record", life_ahead }, { "after that", life_ahead_never }, { "ahead of an older one", life_ahead }, { "after that", life_ahead_older },
                                                                              { "none", life_none }, { "gone", life_gone }, { "none", life_none }, { "a step", life_step }, { "ends after a list", life_ends }, { "had that list", life_had }, { "a record of before", life_before }, { "not known", life_not_known } };
    t_template(t_dir, sizeof(t_dir), "repl_sub_store");
    CHECK(mkdtemp(t_dir));
    zone_file();
    has(&U[0], "a.test.", 5, 3, NULL);
    const uint64_t seed = t_seed;
    t_seed = 9;                                  /* (version 3 of b has the records of version 1, and more) */
    has(&U[0], "b.test.", 1, 3000, NULL);
    t_seed = seed;
    has(&U[0], "c.test.", 1, 1, NULL);
    manifest(&U[0]);
    t_seed = 9;
    has(&U[1], "b.test.", 3, 3050, "allow-transfer { 192.0.2.0/24; };\n");      /* (what a life has to find again in the next one is made here: the contents are made at random) */
    t_seed = seed + 1;
    has(&U[1], "d.test.", 1, 1, "allow-transfer { any; };\n");
    for (size_t i = 0; i < sizeof(LIFE) / sizeof(LIFE[0]); i++) {
        int st;
        printf("    %s\n", LIFE[i].name);
        fflush(stdout);
        const pid_t pid = fork();
        if (pid == 0) {
            LIFE[i].fn();
            fflush(stdout);
            _exit(0);
        }
        CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    }
    for (int u = 0; u < 2; u++) for (int i = 0; i < U[u].n; i++) U[u].z[i].in = false;
    char cmd[450];
    snprintf(cmd, sizeof(cmd), "rm -rf %s %s", t_dir, t_file);
    CHECK(system(cmd) == 0);
}

/* A server that ends at any write, and then a start without an upstream: every zone that has to be there is, with a version that was the confirmed one, and with no later time than when it was so for the last
 * time.  The feed one has a, b and c, then a newer a, and b goes over to the feed two as it is, and c goes */
#define BOTH RS ONE "replicate \"two\" { " UP " };\n"
static void crash_scene(void) {
    atomic_store(&t_now, 1000);
    life(BOTH);
    hello();
    UNTIL(D.lists == 1 && D.nsub == 2);
    csub_t *const one = sub_named("one"), *const two = sub_named("two");
    one->from = &U[0];
    two->from = &U[1];
    has(&U[1], "d.test.", 1, 1, NULL);
    manifest(&U[1]);
    root(one);
    root(two);
    UNTIL(stored("a.test.", 1, false) && stored("b.test.", 1, false) && stored("c.test.", 1, false) && stored("d.test.", 1, false) && at_time(sub_time("one"), 1000));
    atomic_store(&t_now, 2000);
    fresh(one);
    fresh(two);
    UNTIL(at_time(sub_time("one"), 2000) && at_time(sub_time("two"), 2000));
    *uz(&U[1], "b.test.") = *uz(&U[0], "b.test.");
    manifest(&U[1]);
    has_not(&U[0], "b.test.");
    has_not(&U[0], "c.test.");
    has(&U[0], "a.test.", 2, 3, NULL);
    manifest(&U[0]);
    g_diff = DIFF;                               /* (version 2 of a comes as one) */
    atomic_store(&t_now, 3000);
    root(two);                                   /* (two lists b before one lets it go, as when a zone moves between them) */
    UNTIL(in_force(two));
    root(one);
    UNTIL(in_force(one) && served("a.test.", 2) && !zone_is(VIEW, "c.test.").in);
    UNTIL(stored("a.test.", 2, false) && stored("b.test.", 1, false) && at_time(sub_time("one"), 3000) && at_time(sub_time("two"), 3000));
    atomic_store(&t_now, 4000);
    fresh(one);
    fresh(two);
    UNTIL(at_time(sub_time("one"), 4000) && at_time(sub_time("two"), 4000) && records('r') == 3 && records('s') == 2);
}
static bool between(const is_t *z, uint32_t serial, time_t from, time_t to) { return z->in && z->data && z->serial == serial && z->ok >= from - 4 && z->ok <= to; }
static void crash_after(void) {
    life(BOTH);
    const is_t a = zone_is(VIEW, "a.test."), b = zone_is(VIEW, "b.test."), c = zone_is(VIEW, "c.test.");
    CHECK(!a.in || between(&a, 1, 1000, 2000) || between(&a, 2, 3000, 4000));
    CHECK(!b.in || between(&b, 1, 1000, 4000));
    CHECK(!c.in || between(&c, 1, 1000, 2000));
    /* how far the last life was: what was there once is there, and what has come later is not gone.  The feeds have their time last */
    if (sub_time("one") >= 2000 - 4) CHECK(a.in && b.in);
    if (sub_time("one") >= 3000 - 4) CHECK(!c.in);
    if (sub_time("one") >= 3000 - 4 && sub_time("two") >= 3000 - 4) CHECK(b.ok >= 3000 - 4);
    if (at_time(sub_time("one"), 4000)) CHECK(a.serial == 2 && at_time(a.ok, 4000));
}
static int in_child(void (*fn)(void), int stop) {
    int st;
    fflush(stdout);
    const pid_t pid = fork();
    if (pid == 0) {
        t_stop = stop;
        fn();
        fflush(stdout);
        _exit(0);
    }
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st));
    return WEXITSTATUS(st);
}
static void crashes(void) {
    has(&U[0], "a.test.", 1, 3, NULL);
    has(&U[0], "b.test.", 1, 1, NULL);
    has(&U[0], "c.test.", 1, 1, NULL);
    manifest(&U[0]);
    int stop = 1;
    for (int end = 42; end == 42; stop++) {
        t_template(t_dir, sizeof(t_dir), "repl_sub_store");
        CHECK(mkdtemp(t_dir));
        end = in_child(crash_scene, stop);
        CHECK(end == 42 || end == 0);
        CHECK(in_child(crash_after, 0) == 0);
        char cmd[220];
        snprintf(cmd, sizeof(cmd), "rm -rf %s", t_dir);
        CHECK(system(cmd) == 0);
    }
    printf("    (%d moments)\n", stop - 2);
    CHECK(stop > 30);
    for (int u = 0; u < 2; u++) for (int i = 0; i < U[u].n; i++) U[u].z[i].in = false;
}

#define PART(f) do { wd_next(#f); RUN(f); } while (0)
int main(void) {
    printf("test_repl_sub\n");
    signal(SIGPIPE, SIG_IGN);
    wd_start("test_repl_sub", 280);
    PART(stores);
    PART(crashes);
    atomic_store(&g_privilege_drop_complete, true);
    repl_sub_prepare();
    CHECK(g_times >= 1 && g_times <= 8);
    g_times = 8;                                 /* (as with one CPU; only while queries come) */
    pthread_t relay_reads;
    CHECK(pthread_create(&relay_reads, NULL, relay_thread, NULL) == 0);
    PART(one_zone);
    PART(many);
    PART(rests);
    PART(failures);
    PART(rules);
    PART(bad_zone);
    PART(long_name);
    PART(changes);
    PART(differences);
    PART(clock_set);
    PART(times);
    PART(ages);
    PART(never_younger);
    PART(two_lists);
    PART(lists_at_random);
    PART(soa_times);
    PART(steps);
    PART(exact);
    PART(relay);
    PART(status);
    PART(names);
    PART(restarts);
    PART(hostile);
    PART(memory);
    PART(databases);
    PART(held_over);
    PART(no_room);
    PART(random_reloads);
    atomic_store(&g_relay_stop, true);
    CHECK(pthread_join(relay_reads, NULL) == 0);
    atomic_store(&g_test_threads_stop, true);
    usleep(300000);
    gc_snapshot_wait_idle();
    for (int u = 0; u < 3; u++) {
        for (int i = 0; i < U[u].n; i++) free(U[u].z[i].s.p);
        for (unsigned k = 0; k < KRM_BUCKETS; k++) free(U[u].bucket[k].p);
    }
    free(D.b);
    printf("test_repl_sub: all tests passed\n");
    return 0;
}
