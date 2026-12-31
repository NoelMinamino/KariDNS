/*
 * test_db_fetch.c - the Backend's side of the fetch stream (dns_db_ingest.c, dns_park.c; D1a milestone 2, design 6.1, 4.3).
 *
 * The real db ingest thread runs in this process (db_ingest_start()) with the three descriptors the supervisor hands it, and the test is the
 * loader on both streams.  A "worker" is the test thread itself: it registers its rings (park_register_worker()), pushes fetch requests with
 * park_fetch_request() as a worker that has parked a query does, and takes the wake keys the ingest thread sends back.
 * Nothing in the server makes a zone leave memory yet, so the test does it by hand: it takes the entry out of the directory's element
 * (the state of an evicted zone) and then asks for the zone.  Cases:
 *   - a request for a zone of a view that takes no database zones, and for a zone that is not in the registry, is answered at once (failed wake)
 *   - a request for a zone that is in memory wakes the worker without a message to the loader
 *   - a request for a zone that is not in memory becomes one FETCH_REQ (a second request for it in flight sends nothing), its answer
 *     (ZONE_BEGIN .. ZONE_IMAGE .. ZONE_END with the request id) installs the zone, makes it resident again and wakes the worker
 *   - a ZONE_FAILED wakes the worker with the failure; a summary updates the serial and the timers of an element that has no data
 *   - a zone nobody asked for is read and thrown away: no zone appears, the stream goes on
 *   - bytes that are not KDB1 close the fetch stream; a request then is failed at once; a new pair of descriptors over the control socket
 *     (a restarted loader) gets the requests that were not answered
 *   - both streams busy while requests of queries wait, a yield after every frame: no stream is closed (each reads into its own buffer)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdarg.h>
#include <syslog.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/event.h>
#include <sys/uio.h>

#include "dns_config_parser.h"
#include "dns_db_ingest.h"
#include "dns_db_repl.h"
#include "dns_query_engine.h"
#include "dns_db_stream.h"
#include "dns_dynamic_update.h"
#include "dns_park.h"
#include "dns_server_internal.h"
#include "dns_snapshot_rcu.h"
#include "dns_utils.h"
#include "dns_zone_image.h"
#include "db/zimg_msgs.h"

static int g_checks = 0, g_failed = 0;
#define CHECK(cond) do { g_checks++; if (!(cond)) { g_failed++; \
    printf("  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)
#define CHECK_MSG(cond, ...) do { g_checks++; if (!(cond)) { g_failed++; \
    printf("  [FAIL] %s:%d: %s: ", __FILE__, __LINE__, #cond); printf(__VA_ARGS__); printf("\n"); } } while (0)

/* ---------------------------------------------------------------- the loader's end of a stream */
typedef struct {
    int fd;
    kdb_framer_t fr;
    uint8_t body[KDB_MAX_BODY];
    uint8_t buf[65536];
    bool eof;
    bool skip_cfg;                              /* the fetch stream: ch_next() passes the CONFIGs, which come before the requests ... */
    unsigned ncfg;                              /* ... and counts them */
} ch_t;

static void ch_init(ch_t *c, int fd, kdb_dir_t dir) {
    c->fd = fd;
    c->eof = false;
    c->skip_cfg = false;
    c->ncfg = 0;
    kdb_framer_init(&c->fr, dir, c->body, sizeof(c->body));
}
static void ch_init_fetch(ch_t *c, int fd, kdb_dir_t dir) {
    ch_init(c, fd, dir);
    c->skip_cfg = true;
}

/* the next message, waiting up to ms; false: none (or the end of the stream, c->eof) */
static bool ch_next(ch_t *c, kdb_msg_t *m, int ms) {
    for (;;) {
        kdb_frame_t fr;
        kdb_rc_t rc = kdb_framer_next(&c->fr, &fr);
        if (rc == KDB_OK) {
            char why[KDB_REASON_LEN];
            if (kdb_decode(&fr, KDB_VIEWS_ANY, m, why, sizeof(why)) != KDB_OK) {
                printf("  decode: %s\n", why);
                return false;
            }
            if (m->type == KDB_T_CONFIG) c->ncfg++;
            if (m->type == KDB_T_CONFIG && c->skip_cfg) continue;
            return true;
        }
        if (rc != KDB_MORE) return false;
        struct pollfd p = { c->fd, POLLIN, 0 };
        if (poll(&p, 1, ms) <= 0) return false;
        ssize_t n = read(c->fd, c->buf, sizeof(c->buf));
        if (n <= 0) {
            c->eof = true;
            return false;
        }
        if (kdb_framer_feed(&c->fr, c->buf, (size_t)n) != KDB_OK) return false;
    }
}

static void ch_send(int fd, kdb_enc_t *e) {
    CHECK(!e->err);
    size_t off = 0;
    while (off < e->len) {
        ssize_t n = write(fd, e->buf + off, e->len - off);
        if (n > 0) {
            off += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        break;
    }
    kdb_enc_reset(e);
}

/* HELLO of a loader that has only the zone image: the Backend sends no request before it, and the CONFIG before the first one */
static void send_hello(int fd, kdb_enc_t *e) {
    kdb_enc_begin(e, KDB_T_HELLO);
    kdb_enc_u16(e, 1, KDB_VERSION); kdb_enc_str(e, 2, "test-loader"); kdb_enc_str(e, 3, "sqlite3"); kdb_enc_u32(e, 4, 4243); kdb_enc_u32(e, 5, KDB_FEAT_IMAGE); kdb_enc_u32(e, 6, ZONE_IMAGE_VERSION);
    kdb_enc_end(e);
    ch_send(fd, e);
}

/* ---------------------------------------------------------------- zone data: the zone image of a small zone (tests/db/zimg_msgs.h) */
static void send_zone(int fd, kdb_enc_t *e, uint16_t view, const char *zone, uint32_t serial, uint64_t req, int64_t sid) {
    zone_image_t *img = zi_zone(zone, serial, NULL, NULL, 0);
    zi_zone_msgs(e, view, zone, sid, serial, img, req, NULL, NULL, 0, (int)serial);
    zone_image_free(img);
    ch_send(fd, e);
}

/* a zone of a batch that names a profile (the PROFILE message is the caller's) */
static void send_zone_p(int fd, kdb_enc_t *e, uint16_t view, const char *zone, uint32_t serial, int64_t sid, const char *profile) {
    zone_image_t *img = zi_zone(zone, serial, NULL, NULL, 0);
    zi_zone_msgs(e, view, zone, sid, serial, img, 0, NULL, profile, 0, (int)serial);
    zone_image_free(img);
    ch_send(fd, e);
}

static void send_summary(int fd, kdb_enc_t *e, uint16_t view, const char *zone, uint32_t serial, uint64_t req, int64_t sid) {
    uint8_t dig[KDB_DIGEST_LEN] = { 0 };
    kdb_enc_begin(e, KDB_T_ZONE_BEGIN);
    kdb_enc_u16(e, 1, view); kdb_enc_name(e, 2, zone); kdb_enc_i64(e, 3, sid); kdb_enc_u8(e, 4, KDB_ZK_PRIMARY);
    kdb_enc_u32(e, 5, serial); kdb_enc_u32(e, 6, KDB_ZF_SUMMARY); kdb_enc_u64(e, 7, 0); kdb_enc_bytes(e, 8, dig, sizeof(dig));
    kdb_enc_u64(e, 11, req); kdb_enc_u32(e, 12, 1111); kdb_enc_u32(e, 13, 222); kdb_enc_u32(e, 14, 33333);
    kdb_enc_end(e);
    kdb_enc_begin(e, KDB_T_ZONE_END);
    kdb_enc_u64(e, 1, 0);
    kdb_enc_end(e);
    ch_send(fd, e);
}

/* D1a milestone 4: the summary of a zone of a batch (the directory entry: settings, serial, SOA timers; no data) */
static void send_dir_zone(int fd, kdb_enc_t *e, uint16_t view, const char *zone, uint32_t serial, int64_t sid, const char *settings) {
    uint8_t dig[KDB_DIGEST_LEN] = { 0 };
    kdb_enc_begin(e, KDB_T_ZONE_BEGIN);
    kdb_enc_u16(e, 1, view); kdb_enc_name(e, 2, zone); kdb_enc_i64(e, 3, sid); kdb_enc_u8(e, 4, KDB_ZK_PRIMARY);
    kdb_enc_u32(e, 5, serial); kdb_enc_u32(e, 6, KDB_ZF_SUMMARY); kdb_enc_u64(e, 7, 0); kdb_enc_bytes(e, 8, dig, sizeof(dig));
    if (settings) kdb_enc_str(e, 9, settings);
    kdb_enc_u32(e, 12, 4444); kdb_enc_u32(e, 13, 555); kdb_enc_u32(e, 14, 66666);
    kdb_enc_name(e, 15, "ns1.hosting.example."); kdb_enc_name(e, 16, "host.hosting.example."); kdb_enc_u32(e, 17, 300); kdb_enc_u32(e, 18, 900); kdb_enc_u32(e, 19, 3600);
    kdb_enc_bytes(e, 20, (const uint8_t *)"ns1.hosting.example.\nns2.hosting.example.", 41);
    kdb_enc_end(e);
    kdb_enc_begin(e, KDB_T_ZONE_END);
    kdb_enc_u64(e, 1, 0);
    kdb_enc_end(e);
    ch_send(fd, e);
}

/* D1a step 6: the summary of a zone in a batch whose apex has an NS name inside the zone and one outside it, and glue for the name with the index `gidx` (0: inside the
 * zone, 1: outside, which the Backend does not accept: no apex).  The glue: an A record and an AAAA record. */
static void send_glue_zone(int fd, kdb_enc_t *e, uint16_t view, const char *zone, uint32_t serial, int64_t sid, uint8_t gidx) {
    uint8_t dig[KDB_DIGEST_LEN] = { 0 };
    char ns[300];
    snprintf(ns, sizeof(ns), "ns1.%s\nns2.hosting.example.", zone);
    uint8_t gl[32] = { gidx, 1, 0, 0, 0x0e, 0x10, 192, 0, 2, 53, gidx, 28, 0, 0, 0x02, 0x58, 0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53 };
    kdb_enc_begin(e, KDB_T_ZONE_BEGIN);
    kdb_enc_u16(e, 1, view); kdb_enc_name(e, 2, zone); kdb_enc_i64(e, 3, sid); kdb_enc_u8(e, 4, KDB_ZK_PRIMARY);
    kdb_enc_u32(e, 5, serial); kdb_enc_u32(e, 6, KDB_ZF_SUMMARY); kdb_enc_u64(e, 7, 0); kdb_enc_bytes(e, 8, dig, sizeof(dig));
    kdb_enc_u32(e, 12, 4444); kdb_enc_u32(e, 13, 555); kdb_enc_u32(e, 14, 66666);
    char mn[300];
    snprintf(mn, sizeof(mn), "ns1.%s", zone);
    kdb_enc_name(e, 15, mn); kdb_enc_name(e, 16, "host.hosting.example."); kdb_enc_u32(e, 17, 300); kdb_enc_u32(e, 18, 900); kdb_enc_u32(e, 19, 3600);
    kdb_enc_bytes(e, 20, (const uint8_t *)ns, strlen(ns));
    kdb_enc_bytes(e, 21, gl, sizeof(gl));
    kdb_enc_end(e);
    kdb_enc_begin(e, KDB_T_ZONE_END);
    kdb_enc_u64(e, 1, 0);
    kdb_enc_end(e);
    ch_send(fd, e);
}

/* D1a step 7: the summary of a zone in a batch whose apex has an NS name inside the zone (ns1.ZONE, index 0) and one outside it (ns1.prov.test., index 1), the
 * glue of the first and (nidx != 0xFF) the NOTIFY addresses of tag 22 for the index nidx: an A record 192.0.2.77 and an AAAA record 2001:db8::77 */
static void send_notify_zone(int fd, kdb_enc_t *e, uint16_t view, const char *zone, uint32_t serial, int64_t sid, uint8_t nidx) {
    uint8_t dig[KDB_DIGEST_LEN] = { 0 };
    char ns[300], mn[300];
    snprintf(ns, sizeof(ns), "ns1.%s\nns1.prov.test.", zone);
    snprintf(mn, sizeof(mn), "ns1.%s", zone);
    const uint8_t gl[] = { 0, 1, 0, 0, 0x0e, 0x10, 192, 0, 2, 53 };
    const uint8_t na[] = { nidx, 1, 192, 0, 2, 77, nidx, 28, 0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x77 };
    kdb_enc_begin(e, KDB_T_ZONE_BEGIN);
    kdb_enc_u16(e, 1, view); kdb_enc_name(e, 2, zone); kdb_enc_i64(e, 3, sid); kdb_enc_u8(e, 4, KDB_ZK_PRIMARY);
    kdb_enc_u32(e, 5, serial); kdb_enc_u32(e, 6, KDB_ZF_SUMMARY); kdb_enc_u64(e, 7, 0); kdb_enc_bytes(e, 8, dig, sizeof(dig));
    kdb_enc_u32(e, 12, 4444); kdb_enc_u32(e, 13, 555); kdb_enc_u32(e, 14, 66666);
    kdb_enc_name(e, 15, mn); kdb_enc_name(e, 16, "host.hosting.example."); kdb_enc_u32(e, 17, 300); kdb_enc_u32(e, 18, 900); kdb_enc_u32(e, 19, 3600);
    kdb_enc_bytes(e, 20, (const uint8_t *)ns, strlen(ns));
    kdb_enc_bytes(e, 21, gl, sizeof(gl));
    if (nidx != 0xFF) kdb_enc_bytes(e, 22, na, sizeof(na));
    kdb_enc_end(e);
    kdb_enc_begin(e, KDB_T_ZONE_END);
    kdb_enc_u64(e, 1, 0);
    kdb_enc_end(e);
    ch_send(fd, e);
}

static void send_failed_id(int fd, kdb_enc_t *e, uint16_t view, const char *zone, uint64_t req, int64_t id, const char *why) {
    kdb_enc_begin(e, KDB_T_ZONE_FAILED);
    kdb_enc_u16(e, 1, view); kdb_enc_name(e, 2, zone); kdb_enc_i64(e, 3, id); kdb_enc_str(e, 4, why); kdb_enc_u64(e, 5, req);
    kdb_enc_end(e);
    ch_send(fd, e);
}

static void send_failed_why(int fd, kdb_enc_t *e, uint16_t view, const char *zone, uint64_t req, const char *why) { send_failed_id(fd, e, view, zone, req, 0, why); }

/* a number of the "fetchq:" line of dbstatus (B2 W3); name "hist" with idx picks one of the five bucket counts; ~0 when the line or field is missing */
static unsigned long long fq_field(const char *name, int idx) {
    char st[8192];
    if (db_ingest_status(NULL, NULL, st, sizeof(st)) == 0) return ~0ull;
    const char *l = strstr(st, "\nfetchq: ");
    if (!l) return ~0ull;
    char key[32];
    snprintf(key, sizeof(key), " %s=", name);
    const char *eol = strchr(l + 1, '\n');
    const char *p = strstr(l, key);
    if (!p || (eol && p > eol)) return ~0ull;
    p += strlen(key);
    for (int i = 0; i < idx; i++) {
        p = strchr(p, ',');
        if (!p) return ~0ull;
        p++;
    }
    return strtoull(p, NULL, 10);
}

static void send_failed(int fd, kdb_enc_t *e, uint16_t view, const char *zone, uint64_t req) {
    kdb_enc_begin(e, KDB_T_ZONE_FAILED);
    kdb_enc_u16(e, 1, view); kdb_enc_name(e, 2, zone); kdb_enc_i64(e, 3, 0); kdb_enc_str(e, 4, "no such zone in the database"); kdb_enc_u64(e, 5, req);
    kdb_enc_end(e);
    ch_send(fd, e);
}

/* ---------------------------------------------------------------- the worker's side */
extern _Atomic int64_t g_ing_fetch_timeout_ms;                                 /* dns_db_ingest.c: 30 s, shortened here */
extern _Atomic int64_t g_ing_fetch_gone_ms __attribute__((weak));               /* ... a body that the loader does not send at all: 20 minutes (NULL address: a build without it) */
extern _Atomic int64_t g_ing_zone_stall_ms;                                    /* dns_db_ingest.c: 120 s, shortened here (review 2026-11-23 D-L4) */

static bool wake_next(park_key_t *k, int ms) {
    park_wake_ring_t *r = park_wake_ring(0);
    for (int i = 0; i < ms / 2; i++) {
        if (park_wake_pop(r, k)) return true;
        usleep(2000);
    }
    return false;
}

typedef struct { int fd; kdb_enc_t *e; } hot_sink_t;
static int hot_sink_emit(void *ud) {                 /* a finished WARM_LIST part: to the stream */
    hot_sink_t *h = ud;
    ch_send(h->fd, h->e);
    return 0;
}

static zdir_elem_t *elem_of(const char *view, const char *zone) {
    zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
    zdir_elem_t *e = zdir_find_exact(snapshot_find_view(s, view), zone);
    release_zone_snapshot(s);
    return e;
}

/* take the data of the zone out of memory, as an eviction will: the element stays in the directory, its entry is gone (kept by the test) */
static zone_db_entry_t *evict(const char *zone) {
    zdir_elem_t *e = elem_of("default", zone);
    CHECK(e != NULL);
    zone_db_entry_t *en = zdir_entry(e);
    atomic_store(&e->entry, NULL);
    atomic_store(&e->state, ZDIR_ST_ABSENT);
    return en;
}

/* what the supervisor does after a restart of the loader: one message on the control socket, the Backend's end of the stream and (fetch_fd >= 0)
 * of the fetch stream as SCM_RIGHTS descriptors */
static void hand_over(int ctrl, int main_fd, int fetch_fd) {
    int fds[2] = { main_fd, fetch_fd };
    int n = fetch_fd >= 0 ? 2 : 1;
    for (int i = 0; i < n; i++) fcntl(fds[i], F_SETFL, fcntl(fds[i], F_GETFL, 0) | O_NONBLOCK);
    char byte = 'F';
    struct iovec iov = { &byte, 1 };
    union { struct cmsghdr h; char b[CMSG_SPACE(sizeof(int) * 2)]; } u;
    memset(&u, 0, sizeof(u));
    struct msghdr mh;
    memset(&mh, 0, sizeof(mh));
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    mh.msg_control = u.b;
    mh.msg_controllen = CMSG_SPACE(sizeof(int) * (size_t)n);
    struct cmsghdr *ch = CMSG_FIRSTHDR(&mh);
    ch->cmsg_level = SOL_SOCKET;
    ch->cmsg_type = SCM_RIGHTS;
    ch->cmsg_len = CMSG_LEN(sizeof(int) * (size_t)n);
    memcpy(CMSG_DATA(ch), fds, sizeof(int) * (size_t)n);
    CHECK(sendmsg(ctrl, &mh, 0) == 1);
    for (int i = 0; i < n; i++) close(fds[i]);
}

/* a zone transfer thread waiting for a zone (D1a step 7) */
typedef struct {
    zdir_elem_t *el;
    zone_db_entry_t *res;
    int64_t t0, t1;
} await_t;
static int64_t mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
static void *await_thread(void *arg) {
    await_t *a = arg;
    a->t0 = mono_ms();
    a->res = db_ingest_xfr_await(a->el, "default");
    a->t1 = mono_ms();
    return NULL;
}
static uint16_t elem_flags(const char *zone) {
    dbreg_info_t inf;
    return dbreg_find_info("default", zone, &inf, 1) == 1 ? inf.flags : 0xFFFF;
}

/* 0.8 K6 (M1): what the state was when the lines `initial load complete` and `starting ended after` were written (the ingest thread writes them: the state and the gate of the engine must have changed before the first
 * of them, so that whoever sees it finds the server ready); the sequence numbers say which came first */
static _Atomic int g_log_seq, g_complete_seq, g_complete_starting = -1, g_complete_gate = -1, g_ended_seq;
void syslog(int priority, const char *format, ...) {
    (void)priority;
    if (!format) return;
    const char *msg = format;                                    /* (kdns_syslog() hands the finished line over as syslog(prio, "%s", line)) */
    va_list ap;
    va_start(ap, format);
    if (strcmp(format, "%s") == 0) msg = va_arg(ap, const char *);
    va_end(ap);
    if (!msg) return;
    if (strstr(msg, "initial load complete")) {
        atomic_store(&g_complete_starting, db_ingest_starting() ? 1 : 0);
        atomic_store(&g_complete_gate, atomic_load(&g_db_start_gate) ? 1 : 0);
        atomic_store(&g_complete_seq, atomic_fetch_add(&g_log_seq, 1) + 1);
    } else if (strstr(msg, "starting ended after")) {
        atomic_store(&g_ended_seq, atomic_fetch_add(&g_log_seq, 1) + 1);
    }
}

/* ---------------------------------------------------------------- B2 W5: the admission gate, places and tokens (helpers) */
/* a number of a line of dbstatus: the line that starts with `line` ("fetch", "fetchq", "cache"), the field " name=" ; ~0 when it is not there */
static unsigned long long st_field(const char *line, const char *name) {
    char st[8192], key[48];
    if (db_ingest_status(NULL, NULL, st, sizeof(st)) == 0) return ~0ull;
    snprintf(key, sizeof(key), "\n%s: ", line);
    const char *l = strstr(st, key);
    if (!l) return ~0ull;
    snprintf(key, sizeof(key), " %s=", name);
    const char *eol = strchr(l + 1, '\n');
    const char *p = strstr(l, key);
    if (!p || (eol && p > eol)) return ~0ull;
    return strtoull(p + strlen(key), NULL, 10);
}

/* wait (up to ms) until the number of places in use is n */
static bool wait_places(uint32_t n, int ms) {
    for (int i = 0; i < ms / 5 && park_places_used() != n; i++) usleep(5000);
    return park_places_used() == n;
}

/* the claim mark of `key` is gone, waiting up to 2 s: the ingest thread clears it (fetch_release) at the top of its next round, after the wake was already queued */
static bool not_claimed(uint64_t key) {
    for (int i = 0; i < 400 && park_claim_held(key); i++) usleep(5000);
    return !park_claim_held(key);
}
#define NOT_CLAIMED(key) not_claimed(key)

/* the next FETCH_REQ on the fetch stream of the loader's end (the test), waiting up to ms */
static bool req_next(ch_t *c, kdb_msg_t *m, int ms) { return ch_next(c, m, ms) && m->type == KDB_T_FETCH_REQ; }

/* a configuration with the database settings `dbextra` ("fetch-concurrency 8; fetch-rate 3; memory-limit 1024g;"), made active; waits until the manager's thread has taken
 * the concurrency and the rate in force (dbstatus) and, when memory_limit != 0, set it as the limit in place of the one in the text */
static void gate_cfg(const char *dbextra, unsigned conc, unsigned rate, uint64_t memory_limit) {
    static server_config_t pool[16];
    static int used;
    char conf[1024];
    snprintf(conf, sizeof(conf), "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; %s }; };\n"
             "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n", dbextra);
    server_config_t *c = &pool[used++ % 16];
    CHECK(parse_named_conf(conf, c) == 0);
    if (memory_limit) c->database.memory_limit = memory_limit;
    if (!c->database.memory_limit) c->database.memory_limit_unlimited = true;        /* (0.7: what an unset memory-limit meant when these cases were written; with the store it is the default from the RAM now) */
    atomic_store_explicit(&g_config_db.active, c, memory_order_release);
    for (int i = 0; i < 300 && !(st_field("fetch", "concurrency") == conc && st_field("fetch", "rate") == rate && dbreg_cache_limit() == c->database.memory_limit); i++) usleep(20000);
    usleep(150000);                                               /* (the thread takes the rest of the settings, park-timeout among them, in the same round: it comes every 50 ms) */
    CHECK(st_field("fetch", "concurrency") == conc && st_field("fetch", "rate") == rate && dbreg_cache_limit() == c->database.memory_limit);
}

/* the next wake key of worker w's ring, waiting up to ms (the ingest thread fills the rings one after the other) */
static bool wake_ring_next(int w, park_key_t *kk, int ms) {
    for (int i = 0; i < ms / 2; i++) {
        if (park_wake_pop(park_wake_ring(w), kk)) return true;
        usleep(2000);
    }
    return false;
}

static void drain_wakes(void) {
    park_key_t kk;
    for (int w = 0; w < 4; w++) {
        while (park_wake_pop(park_wake_ring(w), &kk)) {}
        (void)park_wake_take_overflow(park_wake_ring(w));                    /* (a dropped wake: the flag is cleared too) */
    }
}
/* drain_wakes() once the wakes of the fetches that just ended have all been queued: a fetch that ends gives its place back (park_places_used()) before it wakes the workers that waited
 * for it (fetch_complete()), so a test that waits for the places and drains at once can leave a late wake on a ring for the next case (test_db_fetch B2 W8, CI flake 56).  Drained until
 * nothing came for 30 ms, at most 2 s. */
static void drain_wakes_settled(void) {
    park_key_t kk;
    int quiet = 0;
    drain_wakes();
    for (int i = 0; i < 200 && quiet < 3; i++) {
        usleep(10000);
        bool any = false;
        for (int w = 0; w < 4; w++) while (park_wake_pop(park_wake_ring(w), &kk)) any = true;
        quiet = any ? 0 : quiet + 1;
    }
    drain_wakes();
}

/* what a worker does before it asks (fetch_gate() and the request itself, as udp_park() does it): 1 asked with a claim, 0 asked without; never turned away (0.7 P-B), -2 the
 * ring was full */
static int worker_ask(int w, zdir_elem_t *pel, const char *view, const char *zone, uint8_t mode) {
    int g = fetch_gate(view, pel);
    if (!park_fetch_request(w, view, zone, (uint8_t)(KDB_FETCH_PRIO_QUERY | (g == FETCH_GATE_TAKEN ? PARK_PRIO_CLAIMED : 0)), mode)) {
        if (g == FETCH_GATE_TAKEN) park_claim_release(view, zone);
        return -2;
    }
    return g == FETCH_GATE_TAKEN ? 1 : 0;
}

/* the stress case: four workers ask for 40 cold zones as fast as they can while this process is the loader and answers every request "failed" (P-B: none is refused) */
#define GS_W 4
#define GS_Z 40
#define GS_N 3000
static zdir_elem_t *g_gs_el[GS_Z];
static char g_gs_zone[GS_Z][24];
static _Atomic int g_gs_done;
static _Atomic uint64_t g_gs_claimed, g_gs_plain, g_gs_ringfull;
static void *gs_worker(void *arg) {
    int w = (int)(intptr_t)arg;
    unsigned seed = 7919u * (unsigned)(w + 1);
    for (int i = 0; i < GS_N; i++) {
        seed = seed * 1103515245u + 12345u;
        int z = (int)((seed >> 8) % GS_Z);
        uint8_t mode = ((seed >> 20) % 16 == 0) ? KDB_FETCH_SUMMARY : KDB_FETCH_FULL;
        if (mode == KDB_FETCH_SUMMARY) {                                   /* (a summary: no place, no gate; the ingest thread takes a token) */
            if (!park_fetch_request(w, "default", g_gs_zone[z], KDB_FETCH_PRIO_QUERY, mode)) atomic_fetch_add(&g_gs_ringfull, 1);
            else atomic_fetch_add(&g_gs_plain, 1);
        } else {
            int r = worker_ask(w, g_gs_el[z], "default", g_gs_zone[z], mode);
            if (r < 0) atomic_fetch_add(&g_gs_ringfull, 1);
            else atomic_fetch_add(r == 1 ? &g_gs_claimed : &g_gs_plain, 1);
        }
        park_key_t kk;
        while (park_wake_pop(park_wake_ring(w), &kk)) {}                     /* (the worker reads its wake ring) */
        if ((seed >> 24) % 8 == 0) usleep(20);
    }
    atomic_fetch_add(&g_gs_done, 1);
    return NULL;
}

/* the yield case: a worker that keeps a request waiting for the ingest thread (a zone that is not in the registry: answered at once), so that park_fetch_pending() is true
 * whenever a pass over a stream asks */
extern _Atomic int64_t g_ing_yield_ns;                                         /* dns_db_ingest.c: 1 ms, 0 here (a pass yields after every frame while a request waits) */
static _Atomic bool g_yw_stop;
static void *yield_worker(void *arg) {
    (void)arg;
    while (!atomic_load(&g_yw_stop)) {
        (void)park_fetch_request(1, "default", "not-there.yield.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL);
        park_key_t kk;
        while (park_wake_pop(park_wake_ring(1), &kk)) {}
    }
    return NULL;
}

/* the output queues of the two streams (outq_room()): a reader that takes most but never all of what is queued keeps the buffer at the size of the queued bytes, not of everything ever queued
 * (0.7 review: the fetch stream's queue grew without bound behind such a reader) */
static void test_outq_room(void) {
    printf("[the output queue keeps no dead head]\n");
    extern bool db_ingest_test_outq_room(uint8_t **buf, size_t *len, size_t *off, size_t *cap, size_t add);
    uint8_t *buf = NULL;
    size_t len = 0, off = 0, cap = 0, maxcap = 0;
    bool ok = true;
    for (int i = 0; i < 20000 && ok; i++) {
        ok = db_ingest_test_outq_room(&buf, &len, &off, &cap, 1000);
        if (!ok) break;
        memset(buf + len, (int)(i & 0xff), 1000);
        len += 1000;
        off += len - off > 1500 ? len - off - 600 : 900;             /* (the reader leaves 100 .. 600 bytes behind every time: the queue never drains whole) */
        if (cap > maxcap) maxcap = cap;
    }
    CHECK(ok);
    CHECK_MSG(maxcap <= 8192, "the buffer grew to %zu bytes for at most 1600 queued", maxcap);
    /* the live bytes are kept in order across the move */
    len = off = 0;
    CHECK(db_ingest_test_outq_room(&buf, &len, &off, &cap, 3000));
    for (int i = 0; i < 3000; i++) buf[i] = (uint8_t)(i % 251);
    len = 3000;
    off = 2000;
    CHECK(db_ingest_test_outq_room(&buf, &len, &off, &cap, cap - 500));
    CHECK(off == 0 && len == 1000);
    bool same = true;
    for (int i = 0; i < 1000; i++) same = same && buf[i] == (uint8_t)((2000 + i) % 251);
    CHECK(same);
    free(buf);
}

/* the new kqueue of an ingest thread whose wait failed (ing_kq_rebuild()) is made after the control socket was closed too (0.7 review: its -1 was registered, kevent() refused the whole
 * list with EBADF and every later rebuild failed) */
static void test_kq_rebuild(void) {
    printf("[a new kqueue for the ingest thread, with and without the control socket]\n");
    extern int db_ingest_test_kq_rebuild(int ctrl_fd);
    int sp[2];
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sp) == 0);
    int kq = db_ingest_test_kq_rebuild(sp[1]);
    CHECK(kq >= 0);
    if (kq >= 0) close(kq);
    kq = db_ingest_test_kq_rebuild(-1);
    CHECK_MSG(kq >= 0, "the rebuild with a closed control socket failed: %s", strerror(errno));
    if (kq >= 0) {
        struct kevent t;                                  /* (the user events of the list are there: a trigger finds them) */
        EV_SET(&t, PARK_FETCH_IDENT, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
        CHECK(kevent(kq, &t, 1, NULL, 0, NULL) == 0);
        close(kq);
    }
    close(sp[0]);
    close(sp[1]);
}

/* ---------------------------------------------------------------- the zones of the database for the feeds (dns_db_repl.c, without the zone store) */
#define READING "the changes of the database are being read"
#define NOT_ALL "the list of the database's zones is not complete yet"
static bool list_says(const char *view, const char *want) {
    uint64_t token;
    const char *const r = g_repl_db_ops.state(view, &token);
    return want ? r && strcmp(r, want) == 0 : !r;
}
static bool list_comes_to(const char *view, const char *want) {
    for (int i = 0; i < 2000 && !list_says(view, want); i++) usleep(5000);
    return list_says(view, want);
}
static uint64_t list_token(void) {
    uint64_t token;
    (void)g_repl_db_ops.state("default", &token);
    return token;
}
static void batch(int fd, kdb_enc_t *e, uint64_t id, int kind, int one_view) {      /* its beginning */
    kdb_enc_begin(e, KDB_T_BATCH_BEGIN);
    kdb_enc_u64(e, 1, id); kdb_enc_u8(e, 2, (uint8_t)kind); kdb_enc_u64(e, 3, 0);
    if (one_view) kdb_enc_u8(e, 6, 1);
    kdb_enc_end(e);
    ch_send(fd, e);
}
static void batch_over(int fd, kdb_enc_t *e, ch_t *mc, uint64_t id, uint32_t zones, uint32_t failed) {
    kdb_msg_t m;
    kdb_enc_begin(e, KDB_T_BATCH_END);
    kdb_enc_u64(e, 1, id); kdb_enc_u32(e, 2, zones); kdb_enc_u32(e, 3, failed); kdb_enc_u32(e, 4, 0);
    kdb_enc_end(e);
    ch_send(fd, e);
    while (ch_next(mc, &m, 5000) && m.type != KDB_T_BATCH_RESULT) {}
    CHECK(m.type == KDB_T_BATCH_RESULT);
}
/* The lock of the registry is not held by this thread: whoever hears of a zone can take memory for all of them, and a commit of a zone would wait for that.  (Another thread has it for a moment now and then) */
static bool registry_free(void) {
    for (int i = 0; i < 2000; i++) {
        if (pthread_mutex_trylock(&g_zone_db_rebuild_lock) == 0) return pthread_mutex_unlock(&g_zone_db_rebuild_lock) == 0;
        usleep(1000);
    }
    return false;
}
typedef struct { int n, there, never; bool r, s, other; } feed_seen_t;
static void feed_see(void *ud, const char *zone, int what, uint64_t key, uint64_t loc) {
    const bool there = what == 1;
    CHECK(what == 0 || what == 1);                         /* (there are no secondary zones here) */
    feed_seen_t *const w = ud;
    CHECK(registry_free());
    w->n++;
    w->there += there;
    w->never += !there && key == DBREG_FEED_NEVER;
    w->r |= there && strcmp(zone, "r.test.") == 0;
    w->s |= there && strcmp(zone, "s.test.") == 0;
    w->other |= strcmp(zone, "static.test.") == 0 || strcmp(zone, "vz.test.") == 0 || loc != 0 || (there && !(key & 1));
}
static feed_seen_t feed_walk(const char *view) {
    repl_db_cursor_t cur;
    feed_seen_t w;
    memset(&cur, 0, sizeof(cur));
    memset(&w, 0, sizeof(w));
    int r;
    while ((r = g_repl_db_ops.walk(&cur, view, feed_see, &w)) == 1) {}
    CHECK(r == 0);
    return w;
}
static bool make_cold(const char *view, const char *zone);
typedef struct { const char *zone; repl_db_body_t b; int r; } feed_body_t;
static void *feed_body_thread(void *p) {
    feed_body_t *const t = p;
    t->r = g_repl_db_ops.body("default", t->zone, &t->b);
    return NULL;
}
static void feed_zones(int fd, ch_t *fc, kdb_enc_t *e) {
    uint64_t key, was;
    zone_ext_shared_t *sh = NULL;
    kdb_msg_t m;
    const feed_seen_t w = feed_walk("default");
    CHECK_MSG(w.r && w.s && !w.other && w.there == 2 && w.never == w.n - 2 && w.never == 9, "the walk: %d zones, %d there, %d refused", w.n, w.there, w.never);
    CHECK(feed_walk("nosuch").n == 0);
    CHECK(g_repl_db_ops.one("default", "static.test.", &key, &sh) == -1 && !sh && g_repl_db_ops.one("default", "nosuch.test.", &key, &sh) == -1);
    CHECK(g_repl_db_ops.one("default", "forged0.test.", &key, &sh) == 0 && key == DBREG_FEED_NEVER);
    CHECK(g_repl_db_ops.one("default", "s.test.", &was, &sh) == 1 && (was & 1) && !sh);
    /* in memory: its version is held */
    feed_body_t t = { .zone = "s.test." };
    (void)feed_body_thread(&t);
    CHECK(t.r == 1 && t.b.entry && t.b.ver && !t.b.stored && t.b.img == t.b.ver->image && atomic_load(&t.b.ver->xfr_refs) == 1);
    zone_version_t *const v = t.b.ver;
    g_repl_db_ops.drop(&t.b);
    CHECK(atomic_load(&v->xfr_refs) == 0 && !t.b.entry && !t.b.img);
    /* the settings of its next version are in force, and the data is not there yet: not now, and nothing is held */
    zone_db_entry_t *const se = dbreg_lookup_entry("default", "s.test.");
    atomic_store(&se->data_follows, true);
    (void)feed_body_thread(&t);
    CHECK(t.r == -1 && !t.b.entry && atomic_load(&v->xfr_refs) == 0);
    atomic_store(&se->data_follows, false);
    /* an UPDATE has changed it: the digest is not that of its data any more */
    atomic_store(&se->updated, true);
    CHECK(g_repl_db_ops.one("default", "s.test.", &key, &sh) == 1 && key == atomic_load(&se->publish_order) << 1);
    atomic_store(&se->updated, false);
    /* out of memory: the same version, and the loader reads it; a zone that it cannot read, and one that is not there */
    CHECK(dbreg_test_evict("default", "s.test."));
    CHECK(g_repl_db_ops.one("default", "s.test.", &key, &sh) == 1 && key == was);
    pthread_t th;
    CHECK(pthread_create(&th, NULL, feed_body_thread, &t) == 0);
    CHECK(req_next(fc, &m, 5000) && strcmp(m.u.fetch_req.name, "s.test.") == 0);
    send_zone(fd, e, 0, "s.test.", 6, m.u.fetch_req.request_id, 12);
    pthread_join(th, NULL);
    CHECK(t.r == 1 && t.b.entry && zone_image_find_name(t.b.img, "s.test.") == t.b.img->apex_name);
    g_repl_db_ops.drop(&t.b);
    /* queries have every place of fetch-concurrency: a background request is refused then, for as long as that goes on.  The first one was that; then the zone waits for its turn among the queries */
    CHECK(make_cold("default", "s.test."));
    int places = 0;
    while (park_place_take()) places++;
    CHECK(places > 0 && pthread_create(&th, NULL, feed_body_thread, &t) == 0);
    CHECK(!req_next(fc, &m, 500));
    while (places-- > 0) park_place_give();
    CHECK(req_next(fc, &m, 5000) && strcmp(m.u.fetch_req.name, "s.test.") == 0 && m.u.fetch_req.priority == KDB_FETCH_PRIO_QUERY);
    send_zone(fd, e, 0, "s.test.", 6, m.u.fetch_req.request_id, 12);
    pthread_join(th, NULL);
    CHECK(t.r == 1);
    g_repl_db_ops.drop(&t.b);
    t.zone = "nosuch.test.";
    (void)feed_body_thread(&t);
    CHECK(t.r == -1 && !t.b.entry);
    drain_wakes_settled();
}

/* ---------------------------------------------------------------- the views change while requests are out */
/* a configuration with these views ("default" is always the first; dbextra NULL: and no database block), in force: the directory is rebuilt, the ingest thread told */
static void views_cfg(const char *dbextra, const char *views) {
    static server_config_t pool[32];
    static int used;
    const size_t cap = strlen(views) + 1024;
    char *conf = malloc(cap);
    CHECK(conf != NULL && used < 32);
    if (!conf || used >= 32) return;
    if (!dbextra) snprintf(conf, cap, "view \"default\" { match-clients { any; }; };\n%s", views);
    else snprintf(conf, cap, "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; memory-limit 1024g; %s }; };\n"
             "view \"default\" { match-clients { any; }; };\n%s", dbextra, views);
    server_config_t *c = &pool[used++];
    CHECK(parse_named_conf(conf, c) == 0);
    free(conf);
    rebuild_zone_db_from_config(c, false);
    atomic_store_explicit(&g_config_db.active, c, memory_order_release);
    db_ingest_config_changed();
}
static bool wait_cfg(ch_t *mainc, kdb_msg_t *m) {
    while (ch_next(mainc, m, 10000))
        if (m->type == KDB_T_CONFIG) return true;
    return false;
}
/* the next request for vz.test. on the fetch stream (or what else ch_next() gives); the summaries of the zones of the tests before are answered on the way */
static bool vnext(ch_t *c, kdb_msg_t *m, int ms) {
    static kdb_enc_t e;
    while (ch_next(c, m, ms)) {
        if (m->type != KDB_T_FETCH_REQ || strcmp(m->u.fetch_req.name, "vz.test.") == 0) return true;
        const kdb_fetch_req_t r = m->u.fetch_req;
        send_failed(c->fd, &e, r.view, r.name, r.request_id);
    }
    return false;
}
/* ... with this view number and mode; its id.  The CONFIGs before it are counted in c->ncfg */
static uint64_t vreq(ch_t *c, const char *zone, uint16_t view, uint8_t mode) {
    kdb_msg_t m;
    const bool ok = vnext(c, &m, 10000) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, zone) == 0 && m.u.fetch_req.view == view && m.u.fetch_req.mode == mode;
    CHECK_MSG(ok, "want a request for %s in view %u mode %u, got type %04x name %s view %u mode %u", zone, view, mode, m.type, m.type == KDB_T_FETCH_REQ ? m.u.fetch_req.name : "-",
              m.type == KDB_T_FETCH_REQ ? m.u.fetch_req.view : 0, m.type == KDB_T_FETCH_REQ ? m.u.fetch_req.mode : 0);
    return ok ? m.u.fetch_req.request_id : 0;
}
static uint32_t vserial(const char *view, const char *zone) {                  /* the serial of the zone in memory, 0: not in memory */
    zone_db_entry_t *const en = dbreg_lookup_entry(view, zone);
    return en ? atomic_load(&en->serial) : 0;
}
static bool wait_wake(const char *view, const char *zone, bool failed) {
    park_key_t k;
    while (wake_next(&k, 10000))
        if (park_key_is(&k, view, zone)) return k.failed == failed;
    return false;
}

static bool make_cold(const char *view, const char *zone) {                    /* (a queued NOTIFY holds the zone; the control thread takes it, here it is the test) */
    char qv[KARIDNS_VIEW_NAME_MAX], qz[256];
    for (int i = 0; i < 500 && vserial(view, zone) != 0; i++) {
        while (dbreg_notify_pop(qv, sizeof(qv), qz, sizeof(qz))) {}
        if (!dbreg_test_evict(view, zone)) usleep(10000);
    }
    return vserial(view, zone) == 0;
}

#define VINT "view \"int\" { match-clients { any; }; database-file \"/nonexistent/int.db\"; };\n"
#define VINT2 "view \"int\" { match-clients { any; }; database-file \"/nonexistent/int2.db\"; };\n"
#define VEXT "view \"ext\" { match-clients { any; }; database-file \"/nonexistent/ext.db\"; };\n"
static void test_views_change(int ctrl, kdb_enc_t *e) {
    printf("[the views change while requests are out]\n");
    static ch_t mc, fc;
    kdb_msg_t m;
    int a[2], f[2];
    drain_wakes();
    views_cfg("", VINT VEXT);
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, a) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, f) == 0);
    hand_over(ctrl, a[1], f[1]);
    ch_init(&mc, a[0], KDB_FROM_BACKEND);
    ch_init_fetch(&fc, f[0], KDB_FROM_BACKEND);
    send_hello(a[0], e);
    CHECK(wait_cfg(&mc, &m) && m.u.config.n_views == 3);
    /* vz.test. is in both views with the same id and the same serial: nothing in the registry tells the two apart */
    kdb_enc_begin(e, KDB_T_BATCH_BEGIN);
    kdb_enc_u64(e, 1, 1); kdb_enc_u8(e, 2, KDB_BATCH_STARTUP); kdb_enc_u64(e, 3, 0);
    kdb_enc_end(e);
    send_zone(a[0], e, 1, "vz.test.", 5, 0, 71);
    send_zone(a[0], e, 2, "vz.test.", 5, 0, 71);
    kdb_enc_begin(e, KDB_T_BATCH_END);
    kdb_enc_u64(e, 1, 1); kdb_enc_u32(e, 2, 2); kdb_enc_u32(e, 3, 0); kdb_enc_u32(e, 4, 0);
    kdb_enc_end(e);
    ch_send(a[0], e);
    while (ch_next(&mc, &m, 10000) && m.type != KDB_T_BATCH_RESULT) {}
    CHECK(m.type == KDB_T_BATCH_RESULT && m.u.batch_result.n_applied == 2);
    CHECK(list_says("int", NULL) && list_says("ext", NULL) && list_says("nosuch", NULL));      /* (a view that is not there has all of its no zones; that it is not there is said by the configuration) */
    for (int i = 0; i < 200 && (!elem_of("int", "vz.test.") || !elem_of("ext", "vz.test.")); i++) usleep(50000);
    CHECK(elem_of("int", "vz.test.") && elem_of("ext", "vz.test."));
    #define COLD(v) CHECK(make_cold(v, "vz.test."))
    #define ASK(v, mode) CHECK(park_fetch_request(0, v, "vz.test.", KDB_FETCH_PRIO_QUERY, mode))
    drain_wakes();

    /* -- 1. int and ext change places: the request for int is made again with the new number; the answer to the first one, which names the number that is ext's now, is thrown away (it used to be installed in ext) */
    COLD("int"); COLD("ext");
    ASK("int", KDB_FETCH_FULL);
    uint64_t id1 = vreq(&fc, "vz.test.", 1, KDB_FETCH_FULL);
    CHECK(fc.ncfg == 1);                                                         /* (the CONFIG came before the first request) */
    views_cfg("", VEXT VINT);
    CHECK(wait_cfg(&mc, &m));
    uint64_t id2 = vreq(&fc, "vz.test.", 2, KDB_FETCH_FULL);
    CHECK(id2 > id1 && fc.ncfg == 2);
    send_zone(f[0], e, 1, "vz.test.", 101, id1, 71);
    send_zone(f[0], e, 2, "vz.test.", 102, id2, 71);
    CHECK(wait_wake("int", "vz.test.", false));
    CHECK_MSG(vserial("int", "vz.test.") == 102 && vserial("ext", "vz.test.") == 0, "int %u (want 102), ext %u (want 0: not asked for)", vserial("int", "vz.test."), vserial("ext", "vz.test."));

    /* -- 2. the same with the body on its way: its beginning is here when the CONFIG changes, its end comes after it */
    COLD("int");
    ASK("int", KDB_FETCH_FULL);
    id1 = vreq(&fc, "vz.test.", 2, KDB_FETCH_FULL);
    zone_image_t *img = zi_zone("vz.test.", 111, NULL, NULL, 0);
    zi_begin(e, 2, "vz.test.", 71, 111, 111, 0, id1, NULL, NULL, img->n_rrs, img->total_size);
    zi_chunks(e, img, sizeof(zone_image_t), 0);
    ch_send(f[0], e);
    usleep(100000);                                                              /* (it is read; the checks hold as well when it is not) */
    views_cfg("", VINT VEXT);
    CHECK(wait_cfg(&mc, &m));                                                    /* (the body goes on before vreq() answers anything else: nothing may stand in the middle of it) */
    zi_chunks(e, (const uint8_t *)img + sizeof(zone_image_t), img->total_size - sizeof(zone_image_t), 0);
    kdb_enc_begin(e, KDB_T_ZONE_END);
    kdb_enc_u64(e, 1, img->n_rrs);
    kdb_enc_end(e);
    ch_send(f[0], e);
    zone_image_free(img);
    id2 = vreq(&fc, "vz.test.", 1, KDB_FETCH_FULL);
    send_zone(f[0], e, 1, "vz.test.", 112, id2, 71);
    CHECK(wait_wake("int", "vz.test.", false));
    CHECK_MSG(vserial("int", "vz.test.") == 112 && vserial("ext", "vz.test.") == 0, "int %u (want 112), ext %u (want 0)", vserial("int", "vz.test."), vserial("ext", "vz.test."));

    /* -- 3. a summary: the serial of the answer to the old number does not get into the element of the other view */
    COLD("int"); COLD("ext");
    ASK("ext", KDB_FETCH_SUMMARY);
    id1 = vreq(&fc, "vz.test.", 2, KDB_FETCH_SUMMARY);
    views_cfg("", VEXT VINT);
    id2 = vreq(&fc, "vz.test.", 1, KDB_FETCH_SUMMARY);
    send_summary(f[0], e, 2, "vz.test.", 121, id1, 71);
    send_summary(f[0], e, 1, "vz.test.", 122, id2, 71);
    CHECK(wait_wake("ext", "vz.test.", false));
    CHECK_MSG(zdir_serial(elem_of("ext", "vz.test.")) == 122 && zdir_serial(elem_of("int", "vz.test.")) != 121, "ext %u (want 122), int %u (not 121)", zdir_serial(elem_of("ext", "vz.test.")),
              zdir_serial(elem_of("int", "vz.test.")));

    /* -- 4. a CONFIG with the same views (park-timeout changes) goes out too, and the request stays as it is */
    ASK("ext", KDB_FETCH_FULL);
    id1 = vreq(&fc, "vz.test.", 1, KDB_FETCH_FULL);
    unsigned nc = fc.ncfg;
    views_cfg("park-timeout 1234;", VEXT VINT);
    CHECK(!vnext(&fc, &m, 300) && !fc.eof && fc.ncfg == nc + 1);
    send_zone(f[0], e, 1, "vz.test.", 131, id1, 71);
    CHECK(wait_wake("ext", "vz.test.", false));
    CHECK_MSG(vserial("ext", "vz.test.") == 131, "ext %u (want 131)", vserial("ext", "vz.test."));

    /* -- 5. the same number, another database: the request is made again, what was read from the first file is thrown away */
    COLD("int");
    ASK("int", KDB_FETCH_FULL);
    id1 = vreq(&fc, "vz.test.", 2, KDB_FETCH_FULL);
    CHECK(list_says("int", NULL));
    views_cfg("", VEXT VINT2);
    id2 = vreq(&fc, "vz.test.", 2, KDB_FETCH_FULL);
    CHECK(id2 > id1);
    CHECK(list_says("int", NOT_ALL) && list_says("ext", NULL));                  /* (what is there is what the first database had) */
    batch(a[0], e, 7, KDB_BATCH_DIFF, 1);                                        /* a batch that looks at one view says nothing of the others, and does not say which one it was */
    batch_over(a[0], e, &mc, 7, 0, 0);
    CHECK(list_says("int", NOT_ALL));
    batch(a[0], e, 8, KDB_BATCH_DIFF, 0);
    batch_over(a[0], e, &mc, 8, 0, 0);
    CHECK(list_says("int", NULL));
    send_zone(f[0], e, 2, "vz.test.", 141, id1, 71);
    send_zone(f[0], e, 2, "vz.test.", 142, id2, 71);
    CHECK(wait_wake("int", "vz.test.", false) && vserial("int", "vz.test.") == 142);

    /* -- 6. twice in quick succession: the last numbers count, one answer for each id */
    COLD("int"); COLD("ext");
    drain_wakes();
    ASK("int", KDB_FETCH_FULL);
    id1 = vreq(&fc, "vz.test.", 2, KDB_FETCH_FULL);
    views_cfg("", VINT VEXT);
    views_cfg("", "view \"first\" { match-clients { none; }; database none; };\n" VINT VEXT);
    uint64_t last = 0;
    uint16_t lastv = 0;
    for (int i = 0; i < 2 && lastv != 2; i++) {                                  /* (the two can be one for the ingest thread) */
        CHECK(vnext(&fc, &m, 10000) && m.type == KDB_T_FETCH_REQ && m.u.fetch_req.request_id > id1);
        if (last) send_zone(f[0], e, lastv, "vz.test.", 150, last, 71);
        last = m.u.fetch_req.request_id;
        lastv = m.u.fetch_req.view;
        if (!lastv) break;
        if (i == 0 && lastv == 2) break;
    }
    CHECK_MSG(lastv == 2, "the last request names view %u (want 2)", lastv);
    send_zone(f[0], e, 2, "vz.test.", 151, id1, 71);
    send_zone(f[0], e, 2, "vz.test.", 152, last, 71);
    CHECK(wait_wake("int", "vz.test.", false));
    CHECK_MSG(vserial("int", "vz.test.") == 152 && vserial("ext", "vz.test.") == 0, "int %u (want 152), ext %u (want 0)", vserial("int", "vz.test."), vserial("ext", "vz.test."));

    /* -- 7. views leave while requests are out: the queries of the view that is gone are told, the late answer with a number above the count does not close the stream (the loader was started again, and again), the
     *       other view's request goes on */
    COLD("int"); COLD("ext");
    drain_wakes();
    ASK("ext", KDB_FETCH_FULL);
    const uint64_t ie = vreq(&fc, "vz.test.", 3, KDB_FETCH_FULL);
    ASK("int", KDB_FETCH_FULL);
    const uint64_t ii = vreq(&fc, "vz.test.", 2, KDB_FETCH_FULL);
    views_cfg("", VINT);
    id2 = vreq(&fc, "vz.test.", 1, KDB_FETCH_FULL);
    CHECK(wait_wake("ext", "vz.test.", true));
    send_zone(f[0], e, 3, "vz.test.", 161, ie, 71);
    send_zone(f[0], e, 2, "vz.test.", 162, ii, 71);
    send_zone(f[0], e, 1, "vz.test.", 163, id2, 71);
    CHECK(wait_wake("int", "vz.test.", false) && vserial("int", "vz.test.") == 163);
    CHECK(!vnext(&fc, &m, 100) && !fc.eof);
    while (ch_next(&mc, &m, 0)) {}
    CHECK(!mc.eof);

    /* -- 8. the loader dies with a request out and the views change before the next one is up: the new loader gets the CONFIG, then the request with the number of now (the old number made it fail or
     *       close the stream again and again) */
    COLD("int");
    drain_wakes();
    ASK("int", KDB_FETCH_FULL);
    id1 = vreq(&fc, "vz.test.", 1, KDB_FETCH_FULL);
    close(a[0]);
    close(f[0]);
    views_cfg("", "view \"first\" { match-clients { none; }; database none; };\nview \"second\" { match-clients { none; }; database none; };\n" VINT);
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, a) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, f) == 0);
    hand_over(ctrl, a[1], f[1]);
    ch_init(&mc, a[0], KDB_FROM_BACKEND);
    ch_init(&fc, f[0], KDB_FROM_BACKEND);
    CHECK(!ch_next(&fc, &m, 100) && !fc.eof);                                    /* (no request before the HELLO) */
    send_hello(a[0], e);
    CHECK(ch_next(&fc, &m, 10000) && m.type == KDB_T_CONFIG && m.u.config.n_views == 2);      /* (the two that take no database zones are not listed) */
    id2 = vreq(&fc, "vz.test.", 3, KDB_FETCH_FULL);
    CHECK(id2 > id1);
    send_zone(f[0], e, 3, "vz.test.", 172, id2, 71);
    CHECK(wait_wake("int", "vz.test.", false) && vserial("int", "vz.test.") == 172);
    CHECK(wait_cfg(&mc, &m));

    /* -- 9. a CONFIG of nearly KDB_MAX_BODY, twice, and a request behind them while the loader does not read: the stream holds them, and the order is right */
    {
        enum { NV = 1000 };
        const size_t cap = NV * 1200;
        char *vs = malloc(cap), pad[900];
        CHECK(vs != NULL);
        if (!vs) return;
        memset(pad, 'p', sizeof(pad) - 1);
        pad[sizeof(pad) - 1] = '\0';
        for (int round = 0; round < 2; round++) {
            size_t o = (size_t)snprintf(vs, cap, "%s", round ? "" : VINT);
            for (int i = 0; i < NV; i++) o += (size_t)snprintf(vs + o, cap - o, "view \"big%04d%.40s\" { match-clients { none; }; database-file \"/nonexistent/%d/%s.db\"; };\n", i, pad, i, pad);
            if (round) snprintf(vs + o, cap - o, "%s", VINT);
            views_cfg("", vs);
            CHECK(wait_cfg(&mc, &m) && m.u.config.n_views == NV + 2);           /* (the ingest thread has taken it; the fetch stream is not read here) */
            CHECK_MSG(m.u.config.body_len > KDB_MAX_BODY - KDB_MAX_BODY / 16, "the CONFIG has %u octets (of %u)", m.u.config.body_len, KDB_MAX_BODY);
        }
        free(vs);
        COLD("int");
        drain_wakes();
        ASK("int", KDB_FETCH_FULL);
        ch_init_fetch(&fc, f[0], KDB_FROM_BACKEND);
        id2 = vreq(&fc, "vz.test.", NV + 1, KDB_FETCH_FULL);
        CHECK(fc.ncfg == 2 && !fc.eof);
        send_zone(f[0], e, NV + 1, "vz.test.", 182, id2, 71);
        CHECK(wait_wake("int", "vz.test.", false) && vserial("int", "vz.test.") == 182);
    }

    /* -- 10. no CONFIG can be made: both streams are closed, the fetch stream does not go on with the CONFIG of before */
    views_cfg(NULL, "");
    while (ch_next(&mc, &m, 5000)) {}
    while (ch_next(&fc, &m, 5000)) {}
    CHECK_MSG(mc.eof && fc.eof, "the first stream is %s, the fetch stream %s", mc.eof ? "closed" : "open", fc.eof ? "closed" : "open");
    close(a[0]);
    close(f[0]);
    #undef COLD
    #undef ASK
}

/* 0.8: which zones are built beside the queries (dns_long_work.h): all but the body that a query waits for */
extern void (*_Atomic ing_test_job_hook)(bool fetched, bool fill, bool pauses);
static _Atomic unsigned g_jobs_seen[2][2][2];
static void job_seen(bool fetched, bool fill, bool pauses) { atomic_fetch_add(&g_jobs_seen[fetched][fill][pauses], 1); }

/* 0.8 B3: the loader ends in the middle of a batch.  What is there is half of what the database has, and only a batch that has looked at all of the view again ends that */
static void loader_new(int ctrl, kdb_enc_t *e, int a[2], int f[2], ch_t *mc) {
    kdb_msg_t m;
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, a) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, f) == 0);
    hand_over(ctrl, a[1], f[1]);
    ch_init(mc, a[0], KDB_FROM_BACKEND);
    send_hello(a[0], e);
    CHECK(wait_cfg(mc, &m) && m.u.config.n_views == 3);
}
static void batch_over_bad(int fd, kdb_enc_t *e, ch_t *mc, uint64_t id, uint8_t views) {      /* the end of one that could not read these views */
    kdb_msg_t m;
    kdb_enc_begin(e, KDB_T_BATCH_END);
    kdb_enc_u64(e, 1, id); kdb_enc_u32(e, 2, 0); kdb_enc_u32(e, 3, 0); kdb_enc_u32(e, 4, 0); kdb_enc_u8(e, 5, KDB_BEF_VIEW_ERR); kdb_enc_bytes(e, 6, &views, 1);
    kdb_enc_end(e);
    ch_send(fd, e);
    while (ch_next(mc, &m, 5000) && m.type != KDB_T_BATCH_RESULT) {}
    CHECK(m.type == KDB_T_BATCH_RESULT);
}
static void test_batch_cut(int ctrl, kdb_enc_t *e) {
    printf("[the loader ends in the middle of a batch]\n");
    static ch_t mc;
    int a[2], f[2];
    views_cfg("", VINT VEXT);
    loader_new(ctrl, e, a, f, &mc);
    batch(a[0], e, 1, KDB_BATCH_STARTUP, 0);
    batch_over(a[0], e, &mc, 1, 0, 0);
    CHECK(list_says("int", NULL) && list_says("ext", NULL));
    /* one that ends between two batches takes nothing away */
    close(a[0]);
    close(f[0]);
    loader_new(ctrl, e, a, f, &mc);
    CHECK(list_says("int", NULL) && list_says("ext", NULL));
    batch(a[0], e, 1, KDB_BATCH_AUTO, 0);
    send_zone(a[0], e, 1, "cut.test.", 5, 0, 81);
    CHECK(list_comes_to("int", READING));
    close(a[0]);
    close(f[0]);
    CHECK(list_comes_to("int", NOT_ALL) && list_says("ext", NOT_ALL));
    /* the next one: a batch of one zone, one that could not read the view, one that could */
    loader_new(ctrl, e, a, f, &mc);
    batch(a[0], e, 1, KDB_BATCH_ZONE, 0);
    batch_over(a[0], e, &mc, 1, 0, 0);
    CHECK(list_says("int", NOT_ALL) && list_says("ext", NOT_ALL));
    batch(a[0], e, 2, KDB_BATCH_STARTUP, 0);
    batch_over_bad(a[0], e, &mc, 2, 0x02);
    CHECK(list_says("int", NOT_ALL) && list_says("ext", NULL));
    batch(a[0], e, 3, KDB_BATCH_DIFF, 0);
    batch_over(a[0], e, &mc, 3, 0, 0);
    CHECK(list_says("int", NULL) && list_says("ext", NULL));
    close(a[0]);
    close(f[0]);
}

int main(void) {
    atomic_store(&ing_test_job_hook, job_seen);
    test_outq_room();
    test_kq_rebuild();
    printf("[the Backend side of the fetch stream]\n");
    static server_config_t cfg;
    int prc = parse_named_conf("options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; }; };\n"
                               "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n", &cfg);
    CHECK(prc == 0);
    atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
    rebuild_zone_db_from_config(&cfg, false);

    int a[2], f[2], c[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, a) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, f) == 0 && socketpair(AF_UNIX, SOCK_SEQPACKET, 0, c) == 0);
    int ends[3] = { a[1], f[1], c[1] };
    for (int i = 0; i < 3; i++) fcntl(ends[i], F_SETFL, fcntl(ends[i], F_GETFL, 0) | O_NONBLOCK);
    park_register_worker(0, -1);
    CHECK(db_ingest_start(a[1], c[1], f[1]));
    {   /* 0.8 K6: the state begins with the thread: starting, the engine's gate on (no zone store here), the startup batch not ended */
        db_start_info_t si;
        db_ingest_start_info(&si);
        CHECK(si.state == KARIDNS_DB_STATE_STARTING && db_ingest_starting() && !si.batch_ended && si.pending_views == 0 && si.pending[0] == '\0' && si.unread == 0);
        CHECK(atomic_load(&g_db_start_gate) && si.wall0 > 0 && si.wall1 == 0 && si.ms >= 0 && db_start_gate_silent("default"));      /* (every view that takes zones from the database is armed) */
    }

    static ch_t mainc, fetchc;
    ch_init(&mainc, a[0], KDB_FROM_BACKEND);
    ch_init_fetch(&fetchc, f[0], KDB_FROM_BACKEND);
    kdb_enc_t e;
    kdb_enc_init(&e);
    kdb_msg_t m;
    park_key_t k;

    /* the handshake of the first stream gives the Backend its table of views (CONFIG) */
    kdb_enc_begin(&e, KDB_T_HELLO);
    kdb_enc_u16(&e, 1, KDB_VERSION); kdb_enc_str(&e, 2, "test-loader"); kdb_enc_str(&e, 3, "sqlite3"); kdb_enc_u32(&e, 4, 4242); kdb_enc_u32(&e, 5, KDB_FEAT_IMAGE); kdb_enc_u32(&e, 6, ZONE_IMAGE_VERSION);
    kdb_enc_end(&e);
    ch_send(a[0], &e);
    CHECK(ch_next(&mainc, &m, 5000) && m.type == KDB_T_CONFIG && m.u.config.n_views == 1);
    /* 0.7 M2: then the debug level in force, after every handshake */
    CHECK(ch_next(&mainc, &m, 5000) && m.type == KDB_T_DEBUG && m.u.debug.level == 0);
    /* ... and every change of it (karictl trace / notrace: the control thread calls db_ingest_debug_changed()) */
    klog_set_debug_level(3);
    db_ingest_debug_changed();
    CHECK(ch_next(&mainc, &m, 5000) && m.type == KDB_T_DEBUG && m.u.debug.level == 3);
    klog_set_debug_level(0);
    db_ingest_debug_changed();
    CHECK(ch_next(&mainc, &m, 5000) && m.type == KDB_T_DEBUG && m.u.debug.level == 0);

    {   /* 0.8 K6: a startup batch of a load in which a view could not be read (BATCH_END KDB_BEF_VIEW_ERR: an empty one, as the answer to a reload request is) does not end the start */
        kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);
        kdb_enc_u64(&e, 1, 900); kdb_enc_u8(&e, 2, KDB_BATCH_STARTUP); kdb_enc_u64(&e, 3, 0);
        kdb_enc_end(&e);
        kdb_enc_begin(&e, KDB_T_BATCH_END);
        kdb_enc_u64(&e, 1, 900); kdb_enc_u32(&e, 2, 0); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0); kdb_enc_u8(&e, 5, KDB_BEF_VIEW_ERR);
        kdb_enc_end(&e);
        ch_send(a[0], &e);
        CHECK(ch_next(&mainc, &m, 5000) && m.type == KDB_T_BATCH_RESULT);        /* (BATCH_RESULT follows on_batch_end(): it has been looked at) */
        db_start_info_t si;
        db_ingest_start_info(&si);
        CHECK(si.state == KARIDNS_DB_STATE_STARTING && !si.batch_ended && db_ingest_starting() && atomic_load(&g_db_start_gate) && db_start_gate_silent("default"));      /* (no mask: every view was not read) */
        CHECK(list_says("default", NOT_ALL));
    }
    {   /* 0.8 K6 D1: the same, with tag 6 naming the views that could not be read (bit n of octet n/8 = view n): view 1 (there is none here) only: the view `default` was read, so it is not silent any more, but the
         * start does not end with a view that was not */
        kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);
        kdb_enc_u64(&e, 1, 901); kdb_enc_u8(&e, 2, KDB_BATCH_STARTUP); kdb_enc_u64(&e, 3, 0);
        kdb_enc_end(&e);
        const uint8_t mask1[1] = { 0x02 };
        kdb_enc_begin(&e, KDB_T_BATCH_END);
        kdb_enc_u64(&e, 1, 901); kdb_enc_u32(&e, 2, 0); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0); kdb_enc_u8(&e, 5, KDB_BEF_VIEW_ERR); kdb_enc_bytes(&e, 6, mask1, sizeof(mask1));
        kdb_enc_end(&e);
        ch_send(a[0], &e);
        CHECK(ch_next(&mainc, &m, 5000) && m.type == KDB_T_BATCH_RESULT);
        db_start_info_t si;
        db_ingest_start_info(&si);
        CHECK(si.state == KARIDNS_DB_STATE_STARTING && !si.batch_ended && db_ingest_starting() && atomic_load(&g_db_start_gate) && !db_start_gate_silent("default"));
        db_start_gate_arm("default");                                          /* (a view that was cleared is not armed again) */
        CHECK(!db_start_gate_silent("default"));
    }

    CHECK(list_says("default", NULL));                                             /* (the feeds: the view was read, and it has no zone) */
    /* a zone in memory, installed from a batch of the first stream (r.test.), and a second one (s.test.) */
    kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);
    kdb_enc_u64(&e, 1, 1); kdb_enc_u8(&e, 2, KDB_BATCH_STARTUP); kdb_enc_u64(&e, 3, 0);
    kdb_enc_end(&e);
    send_zone(a[0], &e, 0, "r.test.", 5, 0, 11);
    send_zone(a[0], &e, 0, "s.test.", 6, 0, 12);
    kdb_enc_begin(&e, KDB_T_BATCH_END);
    kdb_enc_u64(&e, 1, 1); kdb_enc_u32(&e, 2, 2); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0);
    kdb_enc_end(&e);
    ch_send(a[0], &e);
    int results = 0;
    while (ch_next(&mainc, &m, 5000) && m.type != KDB_T_BATCH_RESULT) results++;
    CHECK(results == 2 && m.type == KDB_T_BATCH_RESULT);
    {   /* 0.8 K6: the end of the loader's startup batch ends the start (no store protocol here): ready, once; the gate is off, the length and the count are kept */
        db_start_info_t si;
        for (int i = 0; i < 100; i++) {
            db_ingest_start_info(&si);
            if (si.state == KARIDNS_DB_STATE_READY) break;
            usleep(50000);
        }
        CHECK(si.state == KARIDNS_DB_STATE_READY && !db_ingest_starting() && si.batch_ended && si.wall1 >= si.wall0 && si.ms >= 0 && si.ms < 60000 && !atomic_load(&g_db_start_gate));
        db_start_info_t sj;
        db_ingest_start_info(&sj);
        CHECK(sj.state == KARIDNS_DB_STATE_READY && sj.ms == si.ms && sj.dropped == si.dropped && sj.wall1 == si.wall1);      /* (fixed once it has ended) */
        CHECK_MSG(atomic_load(&g_complete_starting) == 0 && atomic_load(&g_complete_gate) == 0 && atomic_load(&g_ended_seq) > atomic_load(&g_complete_seq) && atomic_load(&g_complete_seq) > 0,
                  "the state is ready and the gate open when `initial load complete` is written, and the end line follows it (starting %d, gate %d, seq complete %d ended %d)",
                  atomic_load(&g_complete_starting), atomic_load(&g_complete_gate), atomic_load(&g_complete_seq), atomic_load(&g_ended_seq));
    }
    CHECK(dbreg_lookup_entry("default", "r.test.") != NULL && dbreg_lookup_entry("default", "s.test.") != NULL);
    for (int i = 0; i < 100 && !elem_of("default", "r.test."); i++) usleep(50000);            /* (the view delta runs within a second) */
    CHECK(elem_of("default", "r.test.") != NULL && zdir_entry(elem_of("default", "r.test.")) != NULL);

    /* -- 0.7 M3: the image is the loader's claim.  A zone whose image breaks a rule of zone_image_validate_ex() is rejected as a zone, with the rule in the reason: the stream goes
     *    on, nothing of the zone is served, the zone that was there stays.  (The rules themselves are tested on the images in test_zone_image; this is the Backend taking them.) */
    {
        const struct { const char *what; const char *body; bool keep; int kind; const char *want, *want2; } fc[] = {
            { "an owner outside the zone", "@ SOA ns host 9 3600 600 86400 300\n@ NS ns\nns A 192.0.2.1\nhost.other.test. A 192.0.2.9\n", true, 0, "outside the zone", NULL },
            { "an SOA below the apex", "sub SOA ns host 9 3600 600 86400 300\n@ NS ns\nns A 192.0.2.1\n", true, 0, "SOA outside the apex", NULL },
            { "two SOAs without the extended flag", "@ SOA ns host 9 3600 600 86400 300\n@ SOA ns2 host 9 3600 600 86400 300\n@ NS ns\nns A 192.0.2.1\n", true, 0, "several SOA records", NULL },
            { "the image of another zone", NULL, false, 3, "outside the zone", "no data at the apex" },
            { "a class other than IN", "@ SOA ns host 9 3600 600 86400 300\n@ NS ns\nns A 192.0.2.1\nwww A 192.0.2.80\n", false, 4, "class 3", NULL },
            { "a serial that ZONE_BEGIN did not declare", "@ SOA ns host 9 3600 600 86400 300\n@ NS ns\nns A 192.0.2.1\n", false, 5, "not the one ZONE_BEGIN declared", NULL },
            { "the tinydns flag of the image only", "@ SOA ns host 9 3600 600 86400 300\n@ NS ns\nns A 192.0.2.1\n", false, 6, "tinydns flag", NULL },
            { "noise inside the image", "@ SOA ns host 9 3600 600 86400 300\n@ NS ns\nns A 192.0.2.1\nwww A 192.0.2.80\n", false, 7, "the zone image is refused", NULL },
            /* a fixed-size type of another length (RFC 6742 2.1.1: NID is 10 octets; dns_rdata_fixed_len()) */
            { "an NID of 9 octets", "@ SOA ns host 9 3600 600 86400 300\n@ NS ns\nns A 192.0.2.1\nh NID 10 0014:4fff:ff20:ee64\n", false, 8, "the type has", NULL },
        };
        const int nfc = (int)(sizeof(fc) / sizeof(fc[0]));
        kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);
        kdb_enc_u64(&e, 1, 90); kdb_enc_u8(&e, 2, KDB_BATCH_DIFF); kdb_enc_u64(&e, 3, 0);
        kdb_enc_end(&e);
        ch_send(a[0], &e);
        for (int k = 0; k < nfc; k++) {
            char zn[32], text[1200];
            snprintf(zn, sizeof(zn), "forged%d.test.", k);
            snprintf(text, sizeof(text), "$ORIGIN %s\n$TTL 300\n%s", fc[k].kind == 3 ? "other.test." : zn, fc[k].kind == 3 ? "@ SOA ns host 9 3600 600 86400 300\n@ NS ns\nns A 192.0.2.1\n" : fc[k].body);
            zone_image_t *img = zi_from_text_ex(fc[k].kind == 3 ? "other.test." : zn, text, fc[k].keep);
            CHECK_MSG(img != NULL, "the image of case %d (%s) is made", k, fc[k].what);
            if (!img) continue;
            if (fc[k].kind == 4) {
                zone_image_rr_t *rr = (zone_image_rr_t *)(void *)((uint8_t *)img + img->off_rrs);
                for (uint32_t q = 0; q < img->n_rrs; q++)
                    if (rr[q].type == 1) { rr[q].class_val = 3; break; }
            }
            if (fc[k].kind == 8) {
                zone_image_rr_t *rr = (zone_image_rr_t *)(void *)((uint8_t *)img + img->off_rrs);
                for (uint32_t q = 0; q < img->n_rrs; q++)
                    if (rr[q].type == 104) { rr[q].rdata_len = 9; break; }
            }
            if (fc[k].kind == 6) img->flags |= ZONE_IMAGE_F_TINYDNS;
            if (fc[k].kind == 7) for (size_t q = sizeof(zone_image_t); q < img->total_size; q++) ((uint8_t *)img)[q] = (uint8_t)(q * 37 + 11);
            zi_zone_msgs(&e, 0, zn, 900 + k, fc[k].kind == 5 ? 10 : 9, img, 0, NULL, NULL, 0, 9);
            ch_send(a[0], &e);
            zone_image_free(img);
        }
        kdb_enc_begin(&e, KDB_T_BATCH_END);
        kdb_enc_u64(&e, 1, 90); kdb_enc_u32(&e, 2, (uint32_t)nfc); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0);
        kdb_enc_end(&e);
        ch_send(a[0], &e);
        int nrej = 0, nres = 0;
        bool seen[9] = { false };
        while (ch_next(&mainc, &m, 5000) && m.type != KDB_T_BATCH_RESULT) {
            if (m.type != KDB_T_ZONE_RESULT) continue;
            nres++;
            for (int k = 0; k < nfc; k++) {
                char zn[32];
                snprintf(zn, sizeof(zn), "forged%d.test.", k);
                if (strcmp(m.u.zone_result.name, zn) != 0) continue;
                char why[200];
                size_t n = m.u.zone_result.reason.len < sizeof(why) - 1 ? m.u.zone_result.reason.len : sizeof(why) - 1;
                memcpy(why, m.u.zone_result.reason.p, n);
                why[n] = '\0';
                seen[k] = true;
                nrej += m.u.zone_result.status == KDB_ST_REJECTED;
                CHECK_MSG(m.u.zone_result.status == KDB_ST_REJECTED && (strstr(why, fc[k].want) || (fc[k].want2 && strstr(why, fc[k].want2))), "forged image '%s': status %d, reason '%s'", fc[k].what,
                          (int)m.u.zone_result.status, why);
            }
        }
        CHECK(m.type == KDB_T_BATCH_RESULT && m.u.batch_result.n_rejected == (uint32_t)nfc && nrej == nfc && nres == nfc && m.u.batch_result.n_applied == 0);
        for (int k = 0; k < nfc; k++) {
            char zn[32];
            snprintf(zn, sizeof(zn), "forged%d.test.", k);
            CHECK_MSG(seen[k] && dbreg_lookup_entry("default", zn) == NULL, "forged image '%s': a result, and no zone in the registry", fc[k].what);
        }
        CHECK(dbreg_lookup_entry("default", "r.test.") != NULL && dbreg_lookup_entry("default", "s.test.") != NULL);          /* (the zones that were there are as they were) */
    }
    {   /* 0.8 B3: a batch is seen whole or not at all */
        const uint64_t was = list_token();
        batch(a[0], &e, 91, KDB_BATCH_DIFF, 0);
        CHECK(list_comes_to("default", READING));
        batch_over(a[0], &e, &mainc, 91, 0, 0);
        CHECK(list_says("default", NULL) && list_token() > was);
        feed_zones(f[0], &fetchc, &e);
        /* a zone that is refused and cannot be noted either: the list lacks it until all zones have been looked at again, without such a thing.  One that the loader cannot read, and one with a bad image */
        for (int k = 0; k < 2; k++) {
            batch(a[0], &e, 92, KDB_BATCH_DIFF, 0);
            atomic_store(&dbreg_test_add_nomem, 1);
            if (k == 0) {
                kdb_enc_begin(&e, KDB_T_ZONE_FAILED);
                kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, "noroom.test."); kdb_enc_i64(&e, 3, 951); kdb_enc_str(&e, 4, "no SOA");
                kdb_enc_end(&e);
                ch_send(a[0], &e);
            } else {
                zone_image_t *const img = zi_zone("noroom.test.", 9, NULL, NULL, 0);
                zi_zone_msgs(&e, 0, "noroom.test.", 950, 10, img, 0, NULL, NULL, 0, 9);      /* (another serial) */
                ch_send(a[0], &e);
                zone_image_free(img);
            }
            batch_over(a[0], &e, &mainc, 92, k, !k);
            CHECK(atomic_load(&dbreg_test_add_nomem) == 0 && list_says("default", "a zone of the database could not be noted (no memory)"));
            batch(a[0], &e, 93, KDB_BATCH_ZONE, 0);
            batch_over(a[0], &e, &mainc, 93, 0, 0);
            CHECK(!list_says("default", NULL));
            batch(a[0], &e, 94, KDB_BATCH_DIFF, 0);
            batch_over(a[0], &e, &mainc, 94, 0, 0);
            CHECK(list_says("default", NULL));
        }
    }

    /* -- a full rebuild of the zone directory (a zone { } block is added to the configuration) keeps a zone that is out of memory in the index: it
     *    still parks, is fetched and answers (it used to leave the index, and so was REFUSED for good) */
    {
        CHECK(dbreg_test_evict("default", "s.test."));
        static server_config_t cfgX;
        CHECK(parse_named_conf("options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; }; };\n"
                               "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; zone \"added.test\" { type master; }; };\n", &cfgX) == 0);
        rebuild_zone_db_from_config(&cfgX, false);
        zdir_elem_t *se = elem_of("default", "s.test.");
        CHECK(se != NULL && zdir_entry(se) == NULL && atomic_load(&se->state) == ZDIR_ST_ABSENT);
        /* D1a step 6: the zone that left memory has the apex of its image (the SOA question that comes next is answered from it, no fetch) */
        const zdir_apex_t *eap = se ? atomic_load(&se->apex) : NULL;
        CHECK(eap && eap->serial == 6 && eap->soa_ttl == 300 && eap->ns_ttl == 300 && eap->minimum == 300 && eap->refresh == 3600 && eap->retry == 600 && eap->expire == 86400);
        CHECK(eap && eap->n_ns == 1 && eap->mname_len == 12 && eap->rname_len == 13 && eap->ns_len == 12);
        CHECK(eap && memcmp(eap->data, "\3ns1\1s\4test\0\4host\1s\4test\0\3ns1\1s\4test\0", 12 + 13 + 12) == 0);
        CHECK(elem_of("default", "r.test.") != NULL && zdir_entry(elem_of("default", "r.test.")) != NULL);
        CHECK(park_fetch_request(0, "default", "s.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
        CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, "s.test.") == 0);
        CHECK_MSG(!m.u.fetch_req.has_fgp, "a loader without KDB_FEAT_FGP got FETCH_REQ tag 9 (%u): an older loader drops the stream on it", m.u.fetch_req.fg_pressure);     /* (0.7 plan A) */
        send_zone(f[0], &e, 0, "s.test.", 6, m.u.fetch_req.request_id, 12);
        CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", "s.test.") && !k.failed);
        CHECK(zdir_entry(elem_of("default", "s.test.")) != NULL);
    }

    /* -- an eviction cannot overtake an install: from dbreg_lookup_entry_busy() to dbreg_commit() the zone is not taken out (the new version would
     *    be published into an entry that goes to the garbage); an UPDATE that waited for the lock of an entry that was taken out meanwhile does not
     *    change it (SERVFAIL); a zone changed by an UPDATE is not taken out; the byte totals never went below zero */
    {
        zone_db_entry_t *be = dbreg_lookup_entry_busy("default", "r.test.");
        if (be) xfr_entry_release(be);                      /* (the install's reference: here the mark alone keeps the zone in memory) */
        CHECK(be != NULL && (elem_of("default", "r.test.")->flags & ZDIR_F_BUSY));
        CHECK(!dbreg_test_evict("default", "r.test."));
        bool shd = false;
        uint8_t dgr[32], dgs[32];                           /* (a copy: the element's own digest would be copied onto itself) */
        memcpy(dgr, elem_of("default", "r.test.")->digest, 32);
        memcpy(dgs, elem_of("default", "s.test.")->digest, 32);
        CHECK(dbreg_commit("default", "r.test.", be, false, 11, atomic_load(&be->serial), dgr, &shd) == 0);
        CHECK(!(elem_of("default", "r.test.")->flags & ZDIR_F_BUSY) && zdir_entry(elem_of("default", "r.test.")) == be);
        /* an install that fails (dbreg_reject) clears the mark as well; the zone keeps serving its last good version */
        zone_db_entry_t *se = dbreg_lookup_entry_busy("default", "s.test.");
        if (se) xfr_entry_release(se);
        CHECK(se != NULL && (elem_of("default", "s.test.")->flags & ZDIR_F_BUSY));
        CHECK(dbreg_reject("default", "s.test.", 12, "install failed"));
        CHECK(!(elem_of("default", "s.test.")->flags & ZDIR_F_BUSY) && dbreg_lookup_entry("default", "s.test.") == se);
        CHECK(se && dbreg_commit("default", "s.test.", se, false, 12, atomic_load(&se->serial), dgs, &shd) == 0);   /* (clears the error) */
        if (se) atomic_store(&se->updated, true);                                    /* (what an UPDATE leaves) */
        CHECK(!dbreg_test_evict("default", "s.test."));
        if (se) atomic_store(&se->updated, false);
        /* UPDATE against an entry that was taken out while it waited for the lock: the snapshot keeps the entry alive meanwhile */
        zone_db_snapshot_t *hold = acquire_retained_zone_snapshot();
        zone_db_entry_t *ue = dbreg_lookup_entry("default", "r.test.");
        CHECK(ue != NULL && dbreg_test_evict("default", "r.test."));
        uint8_t upd[12];
        memset(upd, 0, sizeof(upd));
        upd[2] = 0x28;                                                 /* opcode UPDATE */
        CHECK(ue && handle_dynamic_update(upd, sizeof(upd), ue, "127.0.0.1", "<none>") == 2);
        release_zone_snapshot(hold);
        for (int i = 0; i < 200 && dbreg_evict_inflight() != 0; i++) usleep(50000);
        /* the zone comes back through the fetch stream as before */
        CHECK(park_fetch_request(0, "default", "r.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
        CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, "r.test.") == 0);
        send_zone(f[0], &e, 0, "r.test.", 5, m.u.fetch_req.request_id, 11);
        CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", "r.test.") && !k.failed);
        CHECK(zone_bytes_underflows() == 0);
    }

    /* ======================================================================================================================================
     * the cache manager (D1a step 5, design 8): memory-limit, GDSF, pins, cold zones, admission.  A second batch brings many zones; the limit is
     * then set (a configuration with memory-limit, which the manager's thread reads) and the manager takes zones out of memory.
     * ====================================================================================================================================== */
    {
        enum { NZ = 2500, NY = 400 };
        char nm[40];
        zone_bytes_t zb0, zb1;
        zone_bytes_get(ZBYTES_DB, &zb0);
        dbreg_cache_stats_t cs0;
        dbreg_cache_stats(&cs0);
        uint64_t ev_base = cs0.evictions;
        kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);
        kdb_enc_u64(&e, 1, 2); kdb_enc_u8(&e, 2, KDB_BATCH_DIFF); kdb_enc_u64(&e, 3, 0);
        kdb_enc_end(&e);
        ch_send(a[0], &e);
        kdb_enc_begin(&e, KDB_T_PROFILE);
        kdb_enc_str(&e, 1, "pinp"); kdb_enc_str(&e, 2, "cache pin;");
        kdb_enc_end(&e);
        ch_send(a[0], &e);
        kdb_enc_begin(&e, KDB_T_PROFILE);
        kdb_enc_str(&e, 1, "ncp"); kdb_enc_str(&e, 2, "cache no-cache;");
        kdb_enc_end(&e);
        ch_send(a[0], &e);
        send_zone_p(a[0], &e, 0, "pin.test.", 1, 900001, "pinp");
        send_zone_p(a[0], &e, 0, "nc.test.", 1, 900002, "ncp");
        for (int i = 0; i < NZ; i++) {
            snprintf(nm, sizeof(nm), "z%04d.test.", i);
            send_zone(a[0], &e, 0, nm, 1, 0, 1000 + i);
        }
        kdb_enc_begin(&e, KDB_T_BATCH_END);
        kdb_enc_u64(&e, 1, 2); kdb_enc_u32(&e, 2, NZ + 2); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0);
        kdb_enc_end(&e);
        ch_send(a[0], &e);
        int nres = 0;
        while (ch_next(&mainc, &m, 10000) && m.type != KDB_T_BATCH_RESULT) nres++;
        CHECK(nres == NZ + 2 && m.type == KDB_T_BATCH_RESULT);
        for (int i = 0; i < 100 && !elem_of("default", "z2499.test."); i++) usleep(50000);
        zone_bytes_get(ZBYTES_DB, &zb1);
        uint64_t added = zb1.resident - zb0.resident;
        CHECK(added > 1000000 && dbreg_lookup_entry("default", "z0000.test.") != NULL && dbreg_lookup_entry("default", "pin.test.") != NULL &&
              dbreg_lookup_entry("default", "nc.test.") != NULL);              /* (no limit: every zone is in memory) */
        printf("  (%d zones add %llu bytes: %llu per zone)\n", NZ + 2, (unsigned long long)added, (unsigned long long)(added / (NZ + 2)));
        dbreg_cache_stats_t cs;
        dbreg_cache_stats(&cs);
        CHECK(cs.limit == 0 && cs.evictions == ev_base && cs.cold == 0);       /* (the hook evictions of the earlier blocks are not counted) */

        /* some zones are asked for (the counters of the entries, as the queries make them): the first ten very often, the next hundred a little */
        for (int i = 0; i < 110; i++) {
            snprintf(nm, sizeof(nm), "z%04d.test.", i);
            zone_db_entry_t *en = dbreg_lookup_entry("default", nm);
            CHECK(en != NULL);
            if (en) atomic_store(&en->ctr[ZCTR_QUERIES], (uint32_t)(i < 10 ? 100000 : 40));
        }
        /* the limit: 60% of what is in memory.  The manager takes zones out until it is at 90% of the limit */
        static server_config_t cfgL;
        CHECK(parse_named_conf("options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; }; };\n"
                               "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n", &cfgL) == 0);
        uint64_t limit = (zb1.resident + zb1.retired) / 10 * 6;
        cfgL.database.memory_limit = limit;
        atomic_store_explicit(&g_config_db.active, &cfgL, memory_order_release);
        bool settled = false;
        for (int i = 0; i < 400 && !settled; i++) {
            usleep(50000);
            dbreg_cache_stats(&cs);
            settled = cs.limit == limit && cs.evictions > 0 && cs.inflight == 0 && cs.resident + cs.retired <= limit;
        }
        CHECK(settled);
        dbreg_cache_stats(&cs);
        printf("  (limit %llu: resident %llu + retired %llu, %llu zones taken out in %llu rounds)\n", (unsigned long long)limit,
               (unsigned long long)cs.resident, (unsigned long long)cs.retired, (unsigned long long)cs.evictions, (unsigned long long)cs.rounds);
        CHECK(cs.evictions >= NZ / 4 && cs.resident + cs.retired <= limit && cs.resident + cs.retired >= limit / 10 * 8);   /* (not much more than needed) */
        int hot_in = 0, mid_in = 0, cold_in = 0;
        for (int i = 0; i < 10; i++) { snprintf(nm, sizeof(nm), "z%04d.test.", i); hot_in += dbreg_lookup_entry("default", nm) != NULL; }
        for (int i = 10; i < 110; i++) { snprintf(nm, sizeof(nm), "z%04d.test.", i); mid_in += dbreg_lookup_entry("default", nm) != NULL; }
        for (int i = 110; i < NZ; i++) { snprintf(nm, sizeof(nm), "z%04d.test.", i); cold_in += dbreg_lookup_entry("default", nm) != NULL; }
        printf("  (still in memory: %d of 10 hot, %d of 100 mid, %d of %d others)\n", hot_in, mid_in, cold_in, NZ - 110);
        CHECK(hot_in == 10 && mid_in == 100 && cold_in < NZ - 110);            /* the zones that are asked for stay; the others go first */
        CHECK(dbreg_lookup_entry("default", "pin.test.") != NULL);              /* pinned: never taken out */
        CHECK(dbreg_lookup_entry("default", "nc.test.") == NULL);               /* no-cache: out as soon as it is old enough */
        zdir_elem_t *ne = elem_of("default", "nc.test.");
        CHECK(ne != NULL && atomic_load(&ne->state) == ZDIR_ST_ABSENT && ne->serial == 1 && ne->digest != NULL);
        if (dbreg_lookup_entry("default", "r.test.")) CHECK(dbreg_test_evict("default", "r.test."));       /* (the test hook goes through the same eviction) */

        /* zones of a batch while the database zones are above the high mark are not built: cold (the directory has the serial and the digest) */
        dbreg_cache_test_pause(true);                                           /* (the manager does not run while the zones come) */
        dbreg_cache_stats(&cs);
        const uint64_t high = limit / 100 * 95, used = cs.resident + cs.retired, room = high > used ? high - used : 0;      /* (the manager stops anywhere between 90 and 95 % of the limit) */
        kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);
        kdb_enc_u64(&e, 1, 3); kdb_enc_u8(&e, 2, KDB_BATCH_DIFF); kdb_enc_u64(&e, 3, 0);
        kdb_enc_end(&e);
        ch_send(a[0], &e);
        for (int i = 0; i < NY; i++) {
            snprintf(nm, sizeof(nm), "y%04d.test.", i);
            send_zone(a[0], &e, 0, nm, 1, 0, 50000 + i);
        }
        kdb_enc_begin(&e, KDB_T_BATCH_END);
        kdb_enc_u64(&e, 1, 3); kdb_enc_u32(&e, 2, NY); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0);
        kdb_enc_end(&e);
        ch_send(a[0], &e);
        nres = 0;
        int n_notres = 0, n_applied = 0;
        while (ch_next(&mainc, &m, 10000) && m.type != KDB_T_BATCH_RESULT) {
            nres++;
            if (m.type == KDB_T_ZONE_RESULT) {
                n_notres += m.u.zone_result.status == KDB_ST_NOT_RESIDENT;
                n_applied += m.u.zone_result.status == KDB_ST_APPLIED;
            }
        }
        CHECK(nres == NY && m.type == KDB_T_BATCH_RESULT);
        for (int i = 0; i < 100 && !elem_of("default", "y0399.test."); i++) usleep(50000);
        dbreg_cache_stats(&cs);
        /* a body that was left out of memory is answered NOT_RESIDENT (the loader then knows the Backend has no data of the zone), the others APPLIED */
        CHECK(n_notres == (int)cs.cold && n_applied == NY - n_notres);
        CHECK(cs.cold > 0 && (cs.cold < NY || room < 2 * (added / (NZ + 2))));      /* the first ones fitted under the high mark (when there was room for one), the rest came cold */
        int ncold = 0, nin = 0;
        char coldzone[40] = "", firstcold[40] = "", coldz[8][40];
        for (int i = 0; i < NY; i++) {
            snprintf(nm, sizeof(nm), "y%04d.test.", i);
            zdir_elem_t *ye = elem_of("default", nm);
            if (!ye) continue;
            nin++;
            if (!zdir_entry(ye)) {
                if (ncold < 8) snprintf(coldz[ncold], sizeof(coldz[0]), "%s", nm);
                ncold++;
                CHECK(atomic_load(&ye->state) == ZDIR_ST_ABSENT && ye->serial == 1 && ye->digest != NULL);
                snprintf(coldzone, sizeof(coldzone), "%s", nm);
                if (!firstcold[0]) snprintf(firstcold, sizeof(firstcold), "%s", nm);
            }
        }
        CHECK(nin == NY && ncold == (int)cs.cold && coldzone[0]);                /* (every zone is in the index, the cold ones without data) */

        /* D1a review 6C: a zone out of memory whose fetch is on its way (LOADING) while the database changes.  The body is left out (NOT_RESIDENT); the summary of the
         * version the directory has now is applied, with its apex (APPLIED), and no SEND_BODY follows, which sent the body again, left out again, and so on until the
         * fetch ended (a full zone read and a diff for every turn).  The summary of another version is told to come whole, once. */
        CHECK(ncold >= 2 && strcmp(firstcold, coldzone) != 0);
        {
            /* (the zones the test took out meanwhile are freed by now: the limit is set to what is used, so that a body is left out again) */
            dbreg_cache_stats(&cs);
            static server_config_t cfgL;
            CHECK(parse_named_conf("options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; }; };\n"
                                   "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n", &cfgL) == 0);
            cfgL.database.memory_limit = cs.resident + cs.retired + 1;
            atomic_store_explicit(&g_config_db.active, &cfgL, memory_order_release);
            usleep(1500000);
            int yi0 = 0;
            CHECK(sscanf(firstcold, "y%d", &yi0) == 1);
            CHECK(park_fetch_request(0, "default", firstcold, KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
            CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, firstcold) == 0);
            const uint64_t ldreq = m.u.fetch_req.request_id;
            zdir_elem_t *le = elem_of("default", firstcold);
            CHECK(le && atomic_load(&le->state) == ZDIR_ST_LOADING && zdir_entry(le) == NULL);
            kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);
            kdb_enc_u64(&e, 1, 9); kdb_enc_u8(&e, 2, KDB_BATCH_DIFF); kdb_enc_u64(&e, 3, 0);
            kdb_enc_end(&e);
            ch_send(a[0], &e);
            send_zone(a[0], &e, 0, firstcold, 2, 0, 50000 + yi0);                  /* the body of the version 2 (the loader thought the zone was in memory) */
            send_dir_zone(a[0], &e, 0, firstcold, 2, 50000 + yi0, NULL);           /* ... its summary, the version the directory has now */
            send_dir_zone(a[0], &e, 0, firstcold, 3, 50000 + yi0, NULL);           /* ... and the summary of a version the directory does not have */
            kdb_enc_begin(&e, KDB_T_BATCH_END);
            kdb_enc_u64(&e, 1, 9); kdb_enc_u32(&e, 2, 3); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0);
            kdb_enc_end(&e);
            ch_send(a[0], &e);
            int ldst[4] = { -1, -1, -1, -1 }, ldn = 0;
            while (ch_next(&mainc, &m, 10000) && m.type != KDB_T_BATCH_RESULT)
                if (m.type == KDB_T_ZONE_RESULT && ldn < 4) ldst[ldn++] = m.u.zone_result.status;
            printf("  (results: %d: %d %d %d; state %d)\n", ldn, ldst[0], ldst[1], ldst[2], (int)atomic_load(&le->state));
            CHECK(ldn == 3 && ldst[0] == KDB_ST_NOT_RESIDENT && ldst[1] == KDB_ST_APPLIED && ldst[2] == KDB_ST_SEND_BODY);
            CHECK(atomic_load(&le->state) == ZDIR_ST_LOADING && le->serial == 2);   /* (the fetch is still on its way; the directory has the version 2) */
            const zdir_apex_t *lap = atomic_load(&le->apex);
            CHECK(lap && lap->serial == 2 && lap->n_ns == 2);                       /* (the apex of the summary that was applied) */
            send_failed(f[0], &e, 0, firstcold, ldreq);                            /* the fetch ends */
            CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", firstcold) && k.failed);
            CHECK(atomic_load(&le->state) == ZDIR_ST_ABSENT);
        }

        /* D1a review 6C: a request for the zone and a request for its summary do not stand in for each other.  A summary in flight, then a query for the zone: the
         * zone is asked for as well; the zone in flight, then a summary for it: no second request (the apex of a zone that leaves memory is made from its image) */
        CHECK(ncold >= 4);
        {
            const char *zs = coldz[1], *zf = coldz[2];
            int ys = 0, yf = 0;
            CHECK(sscanf(zs, "y%d", &ys) == 1 && sscanf(zf, "y%d", &yf) == 1);
            CHECK(park_fetch_request(0, "default", zs, KDB_FETCH_PRIO_QUERY, KDB_FETCH_SUMMARY));
            CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, zs) == 0 && m.u.fetch_req.mode == KDB_FETCH_SUMMARY);
            const uint64_t rs = m.u.fetch_req.request_id;
            CHECK(park_fetch_request(0, "default", zs, KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
            CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, zs) == 0 && m.u.fetch_req.mode == KDB_FETCH_FULL);
            const uint64_t rf = m.u.fetch_req.request_id;
            CHECK(rf != rs);
            send_summary(f[0], &e, 0, zs, 1, rs, 50000 + ys);
            CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", zs) && !k.failed);   /* (the query that asked for the summary) */
            send_zone(f[0], &e, 0, zs, 1, rf, 50000 + ys);
            CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", zs) && !k.failed);
            CHECK(park_fetch_request(0, "default", zf, KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
            CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, zf) == 0 && m.u.fetch_req.mode == KDB_FETCH_FULL);
            const uint64_t rf2 = m.u.fetch_req.request_id;
            CHECK(park_fetch_request(0, "default", zf, KDB_FETCH_PRIO_QUERY, KDB_FETCH_SUMMARY));
            CHECK(!ch_next(&fetchc, &m, 500));                                     /* (no second request) */
            send_zone(f[0], &e, 0, zf, 1, rf2, 50000 + yf);
            CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", zf) && !k.failed);
        }

        /* D1a review 6C: a loader that sends nothing but summaries with a new serial (each replaces the apex block of the zone, and the old one is garbage) makes the
         * ingest thread publish when the bound is passed, not only when some other change comes: the pending count is back to 0 and no garbage is due */
        {
            const char *zg = coldz[3];
            const uint64_t gf0 = dbreg_garbage_forced();
            int yg = 0;
            CHECK(sscanf(zg, "y%d", &yg) == 1);
            kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);
            kdb_enc_u64(&e, 1, 10); kdb_enc_u8(&e, 2, KDB_BATCH_DIFF); kdb_enc_u64(&e, 3, 0);
            kdb_enc_end(&e);
            ch_send(a[0], &e);
            for (int i = 0; i < 1300; i++) send_dir_zone(a[0], &e, 0, zg, 100 + (uint32_t)i, 50000 + yg, NULL);
            kdb_enc_begin(&e, KDB_T_BATCH_END);
            kdb_enc_u64(&e, 1, 10); kdb_enc_u32(&e, 2, 1300); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0);
            kdb_enc_end(&e);
            ch_send(a[0], &e);
            int ngr = 0;
            while (ch_next(&mainc, &m, 20000) && m.type != KDB_T_BATCH_RESULT) ngr++;
            CHECK(ngr == 1300 && m.type == KDB_T_BATCH_RESULT);
            CHECK(dbreg_garbage_forced() > gf0);                                   /* (the bound was passed: a publication was due) */
            for (int i = 0; i < 60 && (dbreg_pending_count() != 0 || dbreg_garbage_due()); i++) usleep(50000);
            CHECK(dbreg_pending_count() == 0 && !dbreg_garbage_due());
            CHECK(elem_of("default", zg) != NULL && elem_of("default", zg)->serial == 100 + 1299);
        }

        /* D1a review 6D: a fetch brings the version the loader read when the request was made.  The directory learns of a newer version meanwhile (the body of it
         * is left out of memory here): what the fetch brings is the older one, and is dropped, not installed; the requests that wait for it are woken (not failed)
         * and ask again */
        CHECK(ncold >= 8);
        {
            const char *zl = coldz[4];
            int yl = 0;
            CHECK(sscanf(zl, "y%d", &yl) == 1);
            CHECK(park_fetch_request(0, "default", zl, KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
            CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, zl) == 0);
            const uint64_t rl = m.u.fetch_req.request_id;
            kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);
            kdb_enc_u64(&e, 1, 11); kdb_enc_u8(&e, 2, KDB_BATCH_DIFF); kdb_enc_u64(&e, 3, 0);
            kdb_enc_end(&e);
            ch_send(a[0], &e);
            send_zone(a[0], &e, 0, zl, 50, 0, 50000 + yl);                         /* the newer version (the loader says: NOT_RESIDENT) */
            kdb_enc_begin(&e, KDB_T_BATCH_END);
            kdb_enc_u64(&e, 1, 11); kdb_enc_u32(&e, 2, 1); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0);
            kdb_enc_end(&e);
            ch_send(a[0], &e);
            int stl = -1;
            while (ch_next(&mainc, &m, 10000) && m.type != KDB_T_BATCH_RESULT)
                if (m.type == KDB_T_ZONE_RESULT) stl = m.u.zone_result.status;
            CHECK(stl == KDB_ST_NOT_RESIDENT);
            zdir_elem_t *le2 = elem_of("default", zl);
            CHECK(le2 && le2->serial == 50 && atomic_load(&le2->state) == ZDIR_ST_LOADING);
            send_zone(f[0], &e, 0, zl, 1, rl, 50000 + yl);                         /* the fetch brings the version 1 */
            CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", zl) && !k.failed);
            CHECK(zdir_entry(le2) == NULL && le2->serial == 50 && atomic_load(&le2->state) == ZDIR_ST_ABSENT);       /* (not installed: the newer version stays) */
        }

        /* D1a review 6E: the body of the version 60 came first and was left out of memory (the directory has the version 60 now); the fetch that was on its way brings
         * that version: it is installed at the first try and nothing is asked for again */
        {
            const char *zc = coldz[7];
            int yc = 0;
            CHECK(sscanf(zc, "y%d", &yc) == 1);
            CHECK(park_fetch_request(0, "default", zc, KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
            CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, zc) == 0);
            const uint64_t rc7 = m.u.fetch_req.request_id;
            kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);
            kdb_enc_u64(&e, 1, 12); kdb_enc_u8(&e, 2, KDB_BATCH_DIFF); kdb_enc_u64(&e, 3, 0);
            kdb_enc_end(&e);
            ch_send(a[0], &e);
            send_zone(a[0], &e, 0, zc, 60, 0, 50000 + yc);
            kdb_enc_begin(&e, KDB_T_BATCH_END);
            kdb_enc_u64(&e, 1, 12); kdb_enc_u32(&e, 2, 1); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0);
            kdb_enc_end(&e);
            ch_send(a[0], &e);
            while (ch_next(&mainc, &m, 10000) && m.type != KDB_T_BATCH_RESULT) {}
            zdir_elem_t *le3 = elem_of("default", zc);
            CHECK(le3 && le3->serial == 60 && zdir_entry(le3) == NULL);
            send_zone(f[0], &e, 0, zc, 60, rc7, 50000 + yc);
            CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", zc) && !k.failed);
            CHECK(zdir_entry(le3) != NULL && le3->serial == 60);
            CHECK(!ch_next(&fetchc, &m, 300));                                      /* (no second request) */
        }

        /* D1a review 6D, changed by 0.7: with the zones in memory above the hard limit a request for a zone is not shed: it waits for room (the room is paused here, so it waits;
         * the request is made when the limit is back to what the zones in memory fit) and a request for a summary is not held up at all (it brings no data) */
        {
            dbreg_cache_stats(&cs);
            static server_config_t cfgH;
            CHECK(parse_named_conf("options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; }; };\n"
                                   "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n", &cfgH) == 0);
            cfgH.database.memory_limit = cs.resident / 4;                             /* (the zones in memory are far above 110% of it) */
            atomic_store_explicit(&g_config_db.active, &cfgH, memory_order_release);
            usleep(1500000);
            const char *zx = coldz[5], *zy = coldz[6];
            int yy = 0;
            CHECK(sscanf(zy, "y%d", &yy) == 1);
            dbreg_cache_test_room_pause(true);
            CHECK(park_fetch_request(0, "default", zx, KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
            CHECK(!ch_next(&fetchc, &m, 300) && !park_wake_pending(park_wake_ring(0)));       /* (waits: not made, nobody is told "not ready") */
            CHECK(park_fetch_request(0, "default", zy, KDB_FETCH_PRIO_QUERY, KDB_FETCH_SUMMARY));
            CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, zy) == 0 && m.u.fetch_req.mode == KDB_FETCH_SUMMARY);
            send_summary(f[0], &e, 0, zy, 1, m.u.fetch_req.request_id, 50000 + yy);
            CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", zy) && !k.failed);
            /* the limit is back to the zones in memory (a reload): no room is needed, the request that waited is made */
            static server_config_t cfgH2;
            CHECK(parse_named_conf("options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; }; };\n"
                                   "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n", &cfgH2) == 0);
            cfgH2.database.memory_limit = cs.resident * 4;
            atomic_store_explicit(&g_config_db.active, &cfgH2, memory_order_release);
            CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, zx) == 0 && m.u.fetch_req.mode == KDB_FETCH_FULL);
            send_failed(f[0], &e, 0, zx, m.u.fetch_req.request_id);
            CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", zx) && k.failed);
            dbreg_cache_test_room_pause(false);
        }

        /* a cold zone is fetched when a query needs it; loaded while the database zones are at the limit and asked for less than what the manager
         * took out last, it answers the waiting queries and is marked to go first */
        dbreg_cache_stats(&cs);
        limit = cs.resident + cs.retired + 1;
        static server_config_t cfgM;                                              /* (a configuration of its own: the manager's thread reads the active one) */
        CHECK(parse_named_conf("options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; }; };\n"
                               "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n", &cfgM) == 0);
        cfgM.database.memory_limit = limit;                                       /* (0.95 limit < used <= limit: above the high mark, not over the limit) */
        atomic_store_explicit(&g_config_db.active, &cfgM, memory_order_release);
        usleep(1500000);                                                          /* (the manager's thread takes the new limit; it is paused) */
        dbreg_cache_test_set_victim_freq(1000);
        CHECK(park_fetch_request(0, "default", coldzone, KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
        CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, coldzone) == 0);
        int yi = 0;
        CHECK(sscanf(coldzone, "y%d", &yi) == 1);
        send_zone(f[0], &e, 0, coldzone, 1, m.u.fetch_req.request_id, 50000 + yi);
        CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", coldzone) && !k.failed);
        dbreg_cache_stats_t cs2;
        dbreg_cache_stats(&cs2);
        zdir_elem_t *fe = elem_of("default", coldzone);
        CHECK(zdir_entry(fe) != NULL && (fe->flags & ZDIR_F_EVICT_NEXT) && cs2.marked == cs.marked + 1);
        dbreg_cache_test_pause(false);
        bool gone = false;
        for (int i = 0; i < 300 && !gone; i++) { usleep(50000); gone = zdir_entry(fe) == NULL; }
        CHECK(gone);                                                              /* (after CACHE_MIN_RESIDENT_MS, whatever the pressure) */

        /* D1a milestone 4 (design 3.3, 6.3): with memory-limit the loader sends the summary of a zone it does not see in memory, also in a batch: the
         * directory learns the zone (serial, SOA timers, settings), no data is built.  A summary for a zone that has its data here changes nothing
         * (UNCHANGED); a pinned zone is read right after its summary (warm-up, priority "warm"). */
        {
            kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);
            kdb_enc_u64(&e, 1, 4); kdb_enc_u8(&e, 2, KDB_BATCH_DIFF); kdb_enc_u64(&e, 3, 0);
            kdb_enc_end(&e);
            ch_send(a[0], &e);
            send_dir_zone(a[0], &e, 0, "dir1.test.", 7, 60001, "allow-transfer { 192.0.2.1; };");
            send_dir_zone(a[0], &e, 0, "dirp.test.", 8, 60002, "cache pin;");
            CHECK(dbreg_lookup_entry("default", "pin.test.") != NULL);
            send_dir_zone(a[0], &e, 0, "pin.test.", 9, 900001, NULL);            /* (it has its data here, in another version: the loader is asked to send it whole) */
            send_dir_zone(a[0], &e, 0, "pin.test.", 1, 900001, NULL);            /* (... and in this version: nothing to do) */
            send_glue_zone(a[0], &e, 0, "glu.test.", 5, 60003, 0);                /* (the addresses of ns1.glu.test, inside the zone) */
            send_glue_zone(a[0], &e, 0, "glubad.test.", 5, 60004, 1);             /* (addresses for ns2.hosting.example: not accepted, no apex) */
            kdb_enc_begin(&e, KDB_T_BATCH_END);
            kdb_enc_u64(&e, 1, 4); kdb_enc_u32(&e, 2, 6); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0);
            kdb_enc_end(&e);
            ch_send(a[0], &e);
            int st_dir1 = -1, st_dirp = -1, st_pin = -1, st_pin2 = -1;
            while (ch_next(&mainc, &m, 10000) && m.type != KDB_T_BATCH_RESULT) {
                if (m.type != KDB_T_ZONE_RESULT) continue;
                if (strcmp(m.u.zone_result.name, "dir1.test.") == 0) st_dir1 = m.u.zone_result.status;
                else if (strcmp(m.u.zone_result.name, "dirp.test.") == 0) st_dirp = m.u.zone_result.status;
                else if (strcmp(m.u.zone_result.name, "pin.test.") == 0) { if (st_pin < 0) st_pin = m.u.zone_result.status; else st_pin2 = m.u.zone_result.status; }
            }
            CHECK(st_dir1 == KDB_ST_APPLIED && st_dirp == KDB_ST_APPLIED && st_pin == KDB_ST_SEND_BODY && st_pin2 == KDB_ST_UNCHANGED);
            for (int i = 0; i < 100 && !elem_of("default", "dirp.test."); i++) usleep(50000);
            zdir_elem_t *d1 = elem_of("default", "dir1.test.");
            CHECK(d1 != NULL && zdir_entry(d1) == NULL && atomic_load(&d1->state) == ZDIR_ST_ABSENT && d1->serial == 7);
            CHECK(d1 && d1->refresh == 4444 && d1->retry == 555 && d1->expire == 66666);
            /* D1a step 6: the apex of the summary is kept with the element (wire names, the TTLs, the serial it describes); the zone that has its data keeps none */
            const zdir_apex_t *dap = d1 ? atomic_load(&d1->apex) : NULL;
            CHECK(dap && dap->serial == 7 && dap->soa_ttl == 900 && dap->minimum == 300 && dap->ns_ttl == 3600 && dap->refresh == 4444 && dap->retry == 555 && dap->expire == 66666);
            CHECK(dap && dap->n_ns == 2 && dap->mname_len == 21 && dap->rname_len == 22 && dap->ns_len == 42);
            CHECK(dap && memcmp(dap->data, "\3ns1\7hosting\7example\0\4host\7hosting\7example\0\3ns1\7hosting\7example\0\3ns2\7hosting\7example\0", 21 + 22 + 42) == 0);
            CHECK(d1 && atomic_load(&d1->sh) != NULL && atomic_load(&d1->sh)->ext.allow_transfer_count == 1);
            CHECK(dap && dap->glue_len == 0);                                      /* (no glue was sent for dir1) */
            /* in-zone glue (tag 21): kept after the NS names, as sent (index, type, TTL, address); glue for a name outside the zone is no apex at all */
            for (int i = 0; i < 100 && !elem_of("default", "glubad.test."); i++) usleep(50000);
            const zdir_apex_t *gap = elem_of("default", "glu.test.") ? atomic_load(&elem_of("default", "glu.test.")->apex) : NULL;
            CHECK(gap && gap->n_ns == 2 && gap->glue_len == 10 + 22);
            CHECK(gap && memcmp(gap->data + gap->mname_len + gap->rname_len + gap->ns_len, (const uint8_t[]){ 0, 1, 0, 0, 0x0e, 0x10, 192, 0, 2, 53, 0, 28, 0, 0, 0x02, 0x58 }, 16) == 0);
            CHECK(elem_of("default", "glubad.test.") != NULL && atomic_load(&elem_of("default", "glubad.test.")->apex) == NULL);
            zdir_elem_t *pe2 = elem_of("default", "pin.test.");
            CHECK(pe2 != NULL && zdir_entry(pe2) != NULL && pe2->serial != 9);   /* (still the zone with its data) */
            CHECK(pe2 && atomic_load(&pe2->apex) == NULL);                        /* (the summary of a zone that has its data brought none to keep) */
            /* the pinned one: a warm-up request follows by itself */
            CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, "dirp.test.") == 0 &&
                  m.u.fetch_req.priority == KDB_FETCH_PRIO_WARM && m.u.fetch_req.mode == KDB_FETCH_FULL);
            send_zone(f[0], &e, 0, "dirp.test.", 8, m.u.fetch_req.request_id, 60002);
            bool got = false;
            for (int i = 0; i < 100 && !got; i++) { usleep(50000); got = dbreg_lookup_entry("default", "dirp.test.") != NULL; }
            CHECK(got);
        }

        /* the limit is taken away: everything is as before (nothing is taken out, nothing comes cold) */
        atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
        for (int i = 0; i < 60 && dbreg_cache_limit() != 0; i++) usleep(50000);
        for (int i = 0; i < 200 && dbreg_evict_inflight() != 0; i++) usleep(50000);
        CHECK(dbreg_cache_limit() == 0 && dbreg_evict_inflight() == 0);
        usleep(300000);
        dbreg_cache_stats(&cs);
        uint64_t ev_before = cs.evictions;
        usleep(500000);
        dbreg_cache_stats(&cs);
        CHECK(cs.evictions == ev_before);

        /* D1a step 7 (design 8.4): the zones of the loader's hot list (WARM_LIST) are read whole with the priority "warm", one at a time until the size of a zone is known
         * (so the others wait on the gate), and a zone that is pinned does not wait behind them and is not lost when the hot items are dropped at the high water mark:
         * wh1, wh2, wh3 are the hot list; wh2 becomes pinned while it waits (the pin could not be added to the list: the hot item holds the place), and whp is a pinned zone
         * of its own that comes while the hot items wait */
        {
            static server_config_t cfgH, cfgT;
            static const char *const hconf = "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; memory-limit 1024g; }; };\n"
                                             "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n";
            CHECK(parse_named_conf(hconf, &cfgH) == 0 && parse_named_conf(hconf, &cfgT) == 0);
            atomic_store_explicit(&g_config_db.active, &cfgH, memory_order_release);
            for (int i = 0; i < 100 && dbreg_cache_limit() == 0; i++) usleep(50000);
            CHECK(dbreg_cache_limit() != 0);
            kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);
            kdb_enc_u64(&e, 1, 6); kdb_enc_u8(&e, 2, KDB_BATCH_DIFF); kdb_enc_u64(&e, 3, 0);
            kdb_enc_end(&e);
            ch_send(a[0], &e);
            send_dir_zone(a[0], &e, 0, "wh1.test.", 3, 70001, NULL);
            send_dir_zone(a[0], &e, 0, "wh2.test.", 3, 70002, NULL);
            send_dir_zone(a[0], &e, 0, "wh3.test.", 3, 70003, NULL);
            kdb_enc_begin(&e, KDB_T_BATCH_END);
            kdb_enc_u64(&e, 1, 6); kdb_enc_u32(&e, 2, 3); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0);
            kdb_enc_end(&e);
            ch_send(a[0], &e);
            while (ch_next(&mainc, &m, 10000) && m.type != KDB_T_BATCH_RESULT) {}
            for (int i = 0; i < 100 && !elem_of("default", "wh3.test."); i++) usleep(50000);
            CHECK(elem_of("default", "wh1.test.") && elem_of("default", "wh2.test.") && elem_of("default", "wh3.test."));

            kdb_hotl_t hl;
            kdb_hotl_init(&hl);
            CHECK(kdb_hotl_add(&hl, "default", "wh1.test.") && kdb_hotl_add(&hl, "default", "wh2.test.") && kdb_hotl_add(&hl, "default", "wh3.test.") &&
                  kdb_hotl_add(&hl, "default", "nosuch.test.") && kdb_hotl_add(&hl, "nosuchview", "wh1.test."));     /* (the last two are not zones of the directory: ignored) */
            hot_sink_t hs = { a[0], &e };
            CHECK(kdb_hot_encode(&hl, &e, KDB_T_WARM_LIST, 1, 0, KDB_HF_LOADED, 5, hot_sink_emit, &hs) == 0);
            kdb_hotl_free(&hl);
            CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, "wh1.test.") == 0 &&
                  m.u.fetch_req.priority == KDB_FETCH_PRIO_WARM && m.u.fetch_req.mode == KDB_FETCH_FULL);
            uint64_t rid1 = m.u.fetch_req.request_id;
            CHECK(!ch_next(&fetchc, &m, 500));                                          /* (the others wait: the size of a zone of the list is not known yet) */

            kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);
            kdb_enc_u64(&e, 1, 7); kdb_enc_u8(&e, 2, KDB_BATCH_DIFF); kdb_enc_u64(&e, 3, 0);
            kdb_enc_end(&e);
            ch_send(a[0], &e);
            send_dir_zone(a[0], &e, 0, "wh2.test.", 4, 70002, "cache pin;");
            send_dir_zone(a[0], &e, 0, "whp.test.", 3, 70004, "cache pin;");
            kdb_enc_begin(&e, KDB_T_BATCH_END);
            kdb_enc_u64(&e, 1, 7); kdb_enc_u32(&e, 2, 2); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0);
            kdb_enc_end(&e);
            ch_send(a[0], &e);
            while (ch_next(&mainc, &m, 10000) && m.type != KDB_T_BATCH_RESULT) {}
            CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, "whp.test.") == 0 &&
                  m.u.fetch_req.priority == KDB_FETCH_PRIO_WARM && m.u.fetch_req.mode == KDB_FETCH_FULL);   /* (a pinned zone does not wait for the hot items) */
            uint64_t ridp = m.u.fetch_req.request_id;
            zdir_elem_t *w2 = elem_of("default", "wh2.test.");
            CHECK(w2 && (w2->flags & ZDIR_F_PIN) && (w2->flags & ZDIR_F_WARM));        /* (pinned, and in the list only as the hot item) */
            send_zone(f[0], &e, 0, "whp.test.", 3, ridp, 70004);
            for (int i = 0; i < 100 && !dbreg_lookup_entry("default", "whp.test."); i++) usleep(50000);
            CHECK(dbreg_lookup_entry("default", "whp.test.") != NULL);
            CHECK(!ch_next(&fetchc, &m, 300));                                          /* (the first hot zone is still on its way) */

            /* the memory is at the high water mark when the first zone of the list is in: the rest of the hot list is dropped, the pinned wh2 is kept */
            dbreg_cache_test_pause(true);                                              /* (the manager would take zones out under this limit and make room) */
            dbreg_cache_stats_t hcs;
            dbreg_cache_stats(&hcs);
            cfgT.database.memory_limit = hcs.resident + hcs.retired + 1;
            atomic_store_explicit(&g_config_db.active, &cfgT, memory_order_release);
            for (int i = 0; i < 100 && dbreg_cache_limit() != cfgT.database.memory_limit; i++) usleep(50000);
            CHECK(dbreg_cache_limit() == cfgT.database.memory_limit);
            const uint64_t dsc0 = atomic_load(&db_ingest_test_warm_scan);
            send_zone(f[0], &e, 0, "wh1.test.", 3, rid1, 70001);
            for (int i = 0; i < 100 && !dbreg_lookup_entry("default", "wh1.test."); i++) usleep(50000);
            CHECK(dbreg_lookup_entry("default", "wh1.test.") != NULL);
            char sbuf[8192];
            for (int i = 0; i < 100; i++) {
                (void)db_ingest_status(NULL, NULL, sbuf, sizeof(sbuf));
                if (strstr(sbuf, "(memory limit 1,")) break;
                usleep(50000);
            }
            CHECK(strstr(sbuf, "loaded=1 ") && strstr(sbuf, "(memory limit 1,"));          /* wh3 was dropped; wh2 was not counted as dropped */
            /* (round 3 review, Low 2) the drop at the mark looks at the hot items and merges the kept one: the counter that the O(1) checks below read counts what is looked at or moved */
            const uint64_t dsc = atomic_load(&db_ingest_test_warm_scan) - dsc0;
            CHECK_MSG(dsc >= 2, "the drop of the hot items at the mark counted %llu looks or moves (2 hot items waited)", (unsigned long long)dsc);
            CHECK(!(elem_of("default", "wh3.test.")->flags & ZDIR_F_WARM));
            atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);     /* room again: the pinned zone is read, the dropped one is not asked for */
            for (int i = 0; i < 100 && dbreg_cache_limit() != 0; i++) usleep(50000);
            CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, "wh2.test.") == 0 && m.u.fetch_req.mode == KDB_FETCH_FULL);
            send_zone(f[0], &e, 0, "wh2.test.", 4, m.u.fetch_req.request_id, 70002);
            for (int i = 0; i < 100 && !dbreg_lookup_entry("default", "wh2.test."); i++) usleep(50000);
            CHECK(dbreg_lookup_entry("default", "wh2.test.") != NULL);
            CHECK(!ch_next(&fetchc, &m, 500));
            dbreg_cache_test_pause(false);
            while (wake_next(&k, 100)) {}                                              /* (the reads woke nobody: the keys are for the tests that follow) */
        }

        /* A second WARM_LIST (the loader restarted): the size of a zone of the list is estimated from the zones read since THIS list, not from every zone read since
         * the Backend started (the counter behind the "loaded=" of dbstatus is cumulative).  Two zones are read for the first list; the first zone of the second list
         * closes the gate at the high water mark as the first list's would, and the others are dropped.  Divided by every zone ever read (4), the estimate would be a
         * quarter of a zone and the next zone would be asked for. */
        {
            static server_config_t cfgS, cfgU;
            static const char *const sconf = "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; memory-limit 1024g; }; };\n"
                                             "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n";
            CHECK(parse_named_conf(sconf, &cfgS) == 0 && parse_named_conf(sconf, &cfgU) == 0);
            atomic_store_explicit(&g_config_db.active, &cfgS, memory_order_release);
            for (int i = 0; i < 100 && dbreg_cache_limit() == 0; i++) usleep(50000);
            CHECK(dbreg_cache_limit() != 0);
            dbreg_cache_test_pause(true);                                              /* (the manager would take zones out under the tight limit below) */
            kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);
            kdb_enc_u64(&e, 1, 8); kdb_enc_u8(&e, 2, KDB_BATCH_DIFF); kdb_enc_u64(&e, 3, 0);
            kdb_enc_end(&e);
            ch_send(a[0], &e);
            static const char *const wsz[5] = { "ws1.test.", "ws2.test.", "ws3.test.", "ws4.test.", "ws5.test." };
            for (int i = 0; i < 5; i++) send_dir_zone(a[0], &e, 0, wsz[i], 3, 71001 + i, NULL);
            kdb_enc_begin(&e, KDB_T_BATCH_END);
            kdb_enc_u64(&e, 1, 8); kdb_enc_u32(&e, 2, 5); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0);
            kdb_enc_end(&e);
            ch_send(a[0], &e);
            while (ch_next(&mainc, &m, 10000) && m.type != KDB_T_BATCH_RESULT) {}
            for (int i = 0; i < 100 && !elem_of("default", "ws5.test."); i++) usleep(50000);
            CHECK(elem_of("default", "ws1.test.") && elem_of("default", "ws5.test."));

            /* the first list: ws1, ws2 */
            dbreg_cache_stats_t s0, s1;
            dbreg_cache_stats(&s0);
            hot_sink_t hs = { a[0], &e };
            kdb_hotl_t hl;
            kdb_hotl_init(&hl);
            CHECK(kdb_hotl_add(&hl, "default", wsz[0]) && kdb_hotl_add(&hl, "default", wsz[1]));
            CHECK(kdb_hot_encode(&hl, &e, KDB_T_WARM_LIST, 2, 0, KDB_HF_LOADED, 5, hot_sink_emit, &hs) == 0);
            kdb_hotl_free(&hl);
            for (int i = 0; i < 2; i++) {
                CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, wsz[i]) == 0 && m.u.fetch_req.priority == KDB_FETCH_PRIO_WARM);
                send_zone(f[0], &e, 0, wsz[i], 3, m.u.fetch_req.request_id, 71001 + i);
                for (int j = 0; j < 100 && !dbreg_lookup_entry("default", wsz[i]); j++) usleep(50000);
                CHECK(dbreg_lookup_entry("default", wsz[i]) != NULL);
            }
            dbreg_cache_stats(&s1);
            uint64_t dz = (s1.resident + s1.retired - s0.resident - s0.retired) / 2;   /* what a zone of this shape adds */
            CHECK(dz >= 300);                                                       /* (the margins below are about 100 bytes: the mark is a multiple of 95) */
            char sbuf[8192];
            for (int i = 0; i < 100; i++) {                                            /* (the dbstatus line counts when the fetch is completed; it follows the install) */
                (void)db_ingest_status(NULL, NULL, sbuf, sizeof(sbuf));
                const char *wl = strstr(sbuf, "\nwarm: ");
                const char *ld = wl ? strstr(wl, " loaded=") : NULL;
                if (ld && strtoul(ld + 8, NULL, 10) >= 3) break;
                usleep(50000);
            }
            const char *wl0 = strstr(sbuf, "\nwarm: ");
            const char *ld0 = wl0 ? strstr(wl0, " loaded=") : NULL;
            unsigned long loaded0 = ld0 ? strtoul(ld0 + 8, NULL, 10) : 0;
            CHECK(loaded0 >= 3);
            const char *dr0 = wl0 ? strstr(wl0, "(memory limit ") : NULL;
            unsigned long dropped0 = dr0 ? strtoul(dr0 + 14, NULL, 10) : 0;

            /* the second list: ws3, ws4, ws5.  Its first zone is asked for (nothing is known about the size of a zone of this list); the limit is set so that this zone
             * brings the memory over the high water mark by half a zone */
            kdb_hotl_init(&hl);
            CHECK(kdb_hotl_add(&hl, "default", wsz[2]) && kdb_hotl_add(&hl, "default", wsz[3]) && kdb_hotl_add(&hl, "default", wsz[4]));
            CHECK(kdb_hot_encode(&hl, &e, KDB_T_WARM_LIST, 3, 0, KDB_HF_LOADED, 5, hot_sink_emit, &hs) == 0);
            kdb_hotl_free(&hl);
            CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, wsz[2]) == 0 && m.u.fetch_req.priority == KDB_FETCH_PRIO_WARM);
            uint64_t rid3 = m.u.fetch_req.request_id;
            uint64_t high = s1.resident + s1.retired + dz + dz / 2;                    /* (the memory after ws3, and half a zone more) */
            cfgU.database.memory_limit = (high / 95 + 1) * 100;                        /* (the high water mark is lim / 100 * 95: from high to high + 94) */
            atomic_store_explicit(&g_config_db.active, &cfgU, memory_order_release);
            for (int i = 0; i < 100 && dbreg_cache_limit() != cfgU.database.memory_limit; i++) usleep(50000);
            CHECK(dbreg_cache_limit() == cfgU.database.memory_limit);
            CHECK(!dbreg_cache_over_high(0));                                          /* (ws3 is not in yet) */
            send_zone(f[0], &e, 0, wsz[2], 3, rid3, 71003);
            for (int i = 0; i < 100 && !dbreg_lookup_entry("default", wsz[2]); i++) usleep(50000);
            CHECK(dbreg_lookup_entry("default", wsz[2]) != NULL);
            CHECK(!dbreg_cache_over_high(0) && dbreg_cache_over_high(dz));              /* (over the mark with one zone more, not with a quarter of one) */
            CHECK(!dbreg_cache_over_high(dz / 4));
            char sbuf2[8192];
            unsigned long dropped1 = dropped0;
            for (int i = 0; i < 100; i++) {
                (void)db_ingest_status(NULL, NULL, sbuf2, sizeof(sbuf2));
                const char *wl = strstr(sbuf2, "\nwarm: ");
                const char *dr = wl ? strstr(wl, "(memory limit ") : NULL;
                dropped1 = dr ? strtoul(dr + 14, NULL, 10) : 0;
                if (dropped1 >= dropped0 + 2) break;
                usleep(50000);
            }
            CHECK(dropped1 == dropped0 + 2);                                            /* ws4 and ws5 were dropped at the mark */
            CHECK(!ch_next(&fetchc, &m, 500));                                          /* ... not asked for */
            atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
            for (int i = 0; i < 100 && dbreg_cache_limit() != 0; i++) usleep(50000);
            dbreg_cache_test_pause(false);
            while (wake_next(&k, 100)) {}
        }

        /* (round 3, ingest-stream#1) a long hot list: every zone is read, in the order of the list, and a take from the head of the warm list moves nothing (before: each take moved the rest
         * of the list down by one, n^2/2 entries of 328 bytes: about 16 GB at the default hot-list-size 10000) */
        {
            static server_config_t cfgW;
            static const char *const wconf = "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; memory-limit 1024g; }; };\n"
                                             "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n";
            CHECK(parse_named_conf(wconf, &cfgW) == 0);
            atomic_store_explicit(&g_config_db.active, &cfgW, memory_order_release);
            for (int i = 0; i < 100 && dbreg_cache_limit() == 0; i++) usleep(50000);
            CHECK(dbreg_cache_limit() != 0);
            enum { WN = 300 };
            static char wn[WN][32];
            kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);
            kdb_enc_u64(&e, 1, 9); kdb_enc_u8(&e, 2, KDB_BATCH_DIFF); kdb_enc_u64(&e, 3, 0);
            kdb_enc_end(&e);
            ch_send(a[0], &e);
            for (int i = 0; i < WN; i++) {
                snprintf(wn[i], sizeof(wn[i]), "wq%03d.test.", i);
                send_dir_zone(a[0], &e, 0, wn[i], 3, 72000 + i, NULL);
            }
            kdb_enc_begin(&e, KDB_T_BATCH_END);
            kdb_enc_u64(&e, 1, 9); kdb_enc_u32(&e, 2, WN); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0);
            kdb_enc_end(&e);
            ch_send(a[0], &e);
            while (ch_next(&mainc, &m, 10000) && m.type != KDB_T_BATCH_RESULT) {}
            for (int i = 0; i < 100 && !elem_of("default", wn[WN - 1]); i++) usleep(50000);
            CHECK(elem_of("default", wn[0]) && elem_of("default", wn[WN - 1]));
            const uint64_t mv0 = atomic_load(&db_ingest_test_warm_scan);
            kdb_hotl_t hl;
            kdb_hotl_init(&hl);
            bool added = true;
            for (int i = 0; i < WN; i++) added = added && kdb_hotl_add(&hl, "default", wn[i]);
            CHECK(added);
            hot_sink_t hs = { a[0], &e };
            CHECK(kdb_hot_encode(&hl, &e, KDB_T_WARM_LIST, 4, 0, KDB_HF_LOADED, 5, hot_sink_emit, &hs) == 0);
            kdb_hotl_free(&hl);
            int got = 0, order_bad = 0;
            for (; got < WN; got++) {
                if (!ch_next(&fetchc, &m, 5000) || m.type != KDB_T_FETCH_REQ) break;
                if (strcmp(m.u.fetch_req.name, wn[got]) != 0 || m.u.fetch_req.priority != KDB_FETCH_PRIO_WARM) order_bad++;
                send_zone(f[0], &e, 0, m.u.fetch_req.name, 3, m.u.fetch_req.request_id, 72000 + atoi(m.u.fetch_req.name + 2));
            }
            for (int i = 0; i < 100 && !dbreg_lookup_entry("default", wn[WN - 1]); i++) usleep(50000);
            const uint64_t moved = atomic_load(&db_ingest_test_warm_scan) - mv0;
            printf("  a hot list of %d zones: %d read, %d out of order, %llu entries looked at or moved by the takes\n", WN, got, order_bad, (unsigned long long)moved);
            CHECK(got == WN && order_bad == 0 && dbreg_lookup_entry("default", wn[WN - 1]) != NULL);
            CHECK_MSG(moved <= WN, "the takes looked at or moved %llu entries of the warm list (%d zones)", (unsigned long long)moved, WN);
            CHECK(!ch_next(&fetchc, &m, 300));
            atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
            for (int i = 0; i < 100 && dbreg_cache_limit() != 0; i++) usleep(50000);
            while (wake_next(&k, 100)) {}
        }

        /* (round 3, review M2) hot items that wait at the gate (the first zone of the list is on its way, its size is not known) and pinned zones that come behind them: a pinned zone is
         * taken without looking at the hot items, and the passes of the ingest thread while the hot items wait look at none of them (before: every take and every pass scanned the
         * whole hot list, and a take behind them moved the shorter side) */
        {
            static server_config_t cfgG;
            static const char *const gconf = "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; memory-limit 1024g; }; };\n"
                                             "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n";
            CHECK(parse_named_conf(gconf, &cfgG) == 0);
            atomic_store_explicit(&g_config_db.active, &cfgG, memory_order_release);
            for (int i = 0; i < 100 && dbreg_cache_limit() == 0; i++) usleep(50000);
            CHECK(dbreg_cache_limit() != 0);
            enum { GH = 300, GP = 40 };
            static char gh[GH][32], gp[GP][32];
            kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);
            kdb_enc_u64(&e, 1, 10); kdb_enc_u8(&e, 2, KDB_BATCH_DIFF); kdb_enc_u64(&e, 3, 0);
            kdb_enc_end(&e);
            ch_send(a[0], &e);
            for (int i = 0; i < GH; i++) {
                snprintf(gh[i], sizeof(gh[i]), "wg%03d.test.", i);
                send_dir_zone(a[0], &e, 0, gh[i], 3, 74000 + i, NULL);
            }
            kdb_enc_begin(&e, KDB_T_BATCH_END);
            kdb_enc_u64(&e, 1, 10); kdb_enc_u32(&e, 2, GH); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0);
            kdb_enc_end(&e);
            ch_send(a[0], &e);
            while (ch_next(&mainc, &m, 10000) && m.type != KDB_T_BATCH_RESULT) {}
            for (int i = 0; i < 100 && !elem_of("default", gh[GH - 1]); i++) usleep(50000);
            CHECK(elem_of("default", gh[0]) && elem_of("default", gh[GH - 1]));
            kdb_hotl_t hl;
            kdb_hotl_init(&hl);
            bool added = true;
            for (int i = 0; i < GH; i++) added = added && kdb_hotl_add(&hl, "default", gh[i]);
            CHECK(added);
            hot_sink_t hs = { a[0], &e };
            CHECK(kdb_hot_encode(&hl, &e, KDB_T_WARM_LIST, 5, 0, KDB_HF_LOADED, 5, hot_sink_emit, &hs) == 0);
            kdb_hotl_free(&hl);
            CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, gh[0]) == 0);
            const uint64_t rid0 = m.u.fetch_req.request_id;
            CHECK(!ch_next(&fetchc, &m, 300));                                          /* (the others wait: the size of a zone of the list is not known yet) */
            const uint64_t sc0 = atomic_load(&db_ingest_test_warm_scan), hs0 = atomic_load(&db_ingest_test_warm_scan_hot);
            kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);
            kdb_enc_u64(&e, 1, 11); kdb_enc_u8(&e, 2, KDB_BATCH_DIFF); kdb_enc_u64(&e, 3, 0);
            kdb_enc_end(&e);
            ch_send(a[0], &e);
            for (int i = 0; i < GP; i++) {
                snprintf(gp[i], sizeof(gp[i]), "wgp%02d.test.", i);
                send_dir_zone(a[0], &e, 0, gp[i], 3, 74500 + i, "cache pin;");
            }
            kdb_enc_begin(&e, KDB_T_BATCH_END);
            kdb_enc_u64(&e, 1, 11); kdb_enc_u32(&e, 2, GP); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0);
            kdb_enc_end(&e);
            ch_send(a[0], &e);
            while (ch_next(&mainc, &m, 10000) && m.type != KDB_T_BATCH_RESULT) {}
            int gotp = 0, badp = 0;
            for (; gotp < GP; gotp++) {
                if (!ch_next(&fetchc, &m, 5000) || m.type != KDB_T_FETCH_REQ) break;
                if (strncmp(m.u.fetch_req.name, "wgp", 3) != 0 || m.u.fetch_req.mode != KDB_FETCH_FULL) badp++;
                send_zone(f[0], &e, 0, m.u.fetch_req.name, 3, m.u.fetch_req.request_id, 74500 + atoi(m.u.fetch_req.name + 3));
            }
            for (int i = 0; i < 100 && !dbreg_lookup_entry("default", gp[GP - 1]); i++) usleep(50000);
            CHECK(!ch_next(&fetchc, &m, 1000));                                         /* (the hot items still wait; the ingest thread makes its passes meanwhile) */
            const uint64_t scan = atomic_load(&db_ingest_test_warm_scan) - sc0, hscan = atomic_load(&db_ingest_test_warm_scan_hot) - hs0;
            printf("  %d hot zones waiting, %d pinned behind them: %d read (%d wrong), %llu entries looked at or moved by the takes and the passes\n", GH, GP, gotp, badp,
                   (unsigned long long)scan);
            CHECK(gotp == GP && badp == 0 && dbreg_lookup_entry("default", gp[GP - 1]) != NULL);
            CHECK_MSG(hscan == 0, "the takes and passes looked at or moved %llu hot entries of the warm list (%llu in all, %d hot zones waiting)", (unsigned long long)hscan, (unsigned long long)scan, GH);
            send_zone(f[0], &e, 0, gh[0], 3, rid0, 74000);
            int goth = 1, orderh = 0;
            for (; goth < GH; goth++) {
                if (!ch_next(&fetchc, &m, 5000) || m.type != KDB_T_FETCH_REQ) break;
                if (strcmp(m.u.fetch_req.name, gh[goth]) != 0) orderh++;
                send_zone(f[0], &e, 0, m.u.fetch_req.name, 3, m.u.fetch_req.request_id, 74000 + atoi(m.u.fetch_req.name + 2));
            }
            for (int i = 0; i < 100 && !dbreg_lookup_entry("default", gh[GH - 1]); i++) usleep(50000);
            CHECK(goth == GH && orderh == 0 && dbreg_lookup_entry("default", gh[GH - 1]) != NULL);
            CHECK(!ch_next(&fetchc, &m, 300));
            atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
            for (int i = 0; i < 100 && dbreg_cache_limit() != 0; i++) usleep(50000);
            while (wake_next(&k, 100)) {}
        }

        /* bodies that queries asked for, or the hot list, and that the loader does not send in time: they are waited for still, and do not keep the rest of the hot list waiting */
        {
            static server_config_t cfgL;
            CHECK(parse_named_conf("options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; memory-limit 1024g; }; };\n"
                                   "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n", &cfgL) == 0);
            atomic_store_explicit(&g_config_db.active, &cfgL, memory_order_release);
            for (int i = 0; i < 100 && dbreg_cache_limit() == 0; i++) usleep(50000);
            CHECK(dbreg_cache_limit() != 0);
            enum { LQ = 8, LH = 3 };                                                    /* (ING_WARM_NFREQ queries, hot zones) */
            char ln[LQ + LH][32];
            uint64_t lid[LQ + LH] = { 0 };
            kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);
            kdb_enc_u64(&e, 1, 912); kdb_enc_u8(&e, 2, KDB_BATCH_DIFF); kdb_enc_u64(&e, 3, 0);
            kdb_enc_end(&e);
            ch_send(a[0], &e);
            for (int i = 0; i < LQ + LH; i++) {
                snprintf(ln[i], sizeof(ln[i]), "wlt%02d.test.", i);
                send_dir_zone(a[0], &e, 0, ln[i], 3, 76000 + i, NULL);
            }
            kdb_enc_begin(&e, KDB_T_BATCH_END);
            kdb_enc_u64(&e, 1, 912); kdb_enc_u32(&e, 2, LQ + LH); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0);
            kdb_enc_end(&e);
            ch_send(a[0], &e);
            while (ch_next(&mainc, &m, 10000) && m.type != KDB_T_BATCH_RESULT) {}
            for (int i = 0; i < 100 && !elem_of("default", ln[LQ + LH - 1]); i++) usleep(50000);
            for (int i = 0; i < LQ; i++) {
                CHECK(park_fetch_request(0, "default", ln[i], KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
                if (ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, ln[i]) == 0) lid[i] = m.u.fetch_req.request_id;
                CHECK_MSG(lid[i] != 0, "%s was not asked for", ln[i]);
            }
            kdb_hotl_t hl;
            kdb_hotl_init(&hl);
            for (int i = LQ; i < LQ + LH; i++) CHECK(kdb_hotl_add(&hl, "default", ln[i]));
            hot_sink_t hs = { a[0], &e };
            CHECK(kdb_hot_encode(&hl, &e, KDB_T_WARM_LIST, 912, 0, KDB_HF_LOADED, 5, hot_sink_emit, &hs) == 0);
            kdb_hotl_free(&hl);
            CHECK(!ch_next(&fetchc, &m, 500));                                          /* (eight bodies for queries are on their way: the hot list waits) */
            g_ing_fetch_timeout_ms = 1000;
            for (int i = LQ; i < LQ + LH; i++) {                                        /* (none is answered: the first waits for the late ones of the queries, each other one for the one before it) */
                const int64_t t0 = mono_ms();
                if (ch_next(&fetchc, &m, 10000) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, ln[i]) == 0) lid[i] = m.u.fetch_req.request_id;
                printf("  %s, of the hot list: asked for %d, after %lld ms\n", ln[i], lid[i] != 0, (long long)(mono_ms() - t0));
                CHECK_MSG(lid[i] != 0, "%s: the hot list waits for bodies that are late: not asked for in 10 s", ln[i]);
                if (!lid[i]) break;
            }
            g_ing_fetch_timeout_ms = 30000;
            for (int i = 0; i < LQ + LH; i++) {
                if (lid[i]) send_zone(f[0], &e, 0, ln[i], 3, lid[i], 76000 + i);
                for (int w = 0; w < 100 && lid[i] && !dbreg_lookup_entry("default", ln[i]); w++) usleep(50000);
                CHECK_MSG(!lid[i] || dbreg_lookup_entry("default", ln[i]) != NULL, "%s: the late body came and was not taken", ln[i]);
            }
            atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
            for (int i = 0; i < 100 && dbreg_cache_limit() != 0; i++) usleep(50000);
            while (wake_next(&k, 100)) {}
            while (ch_next(&fetchc, &m, 300))                                           /* (in a build without this, what still waited) */
                if (m.type == KDB_T_FETCH_REQ) send_zone(f[0], &e, 0, m.u.fetch_req.name, 3, m.u.fetch_req.request_id, 76000 + atoi(m.u.fetch_req.name + 3));
            while (wake_next(&k, 100)) {}
        }

        /* without memory-limit the Backend does not take a summary in a batch (the loader sends one only after CONFIG dir_only; a loader that does it
         * anyway is told the zone was rejected, and nothing is installed) */
        kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);
        kdb_enc_u64(&e, 1, 5); kdb_enc_u8(&e, 2, KDB_BATCH_DIFF); kdb_enc_u64(&e, 3, 0);
        kdb_enc_end(&e);
        ch_send(a[0], &e);
        send_dir_zone(a[0], &e, 0, "dir2.test.", 3, 60003, NULL);
        kdb_enc_begin(&e, KDB_T_BATCH_END);
        kdb_enc_u64(&e, 1, 5); kdb_enc_u32(&e, 2, 1); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0);
        kdb_enc_end(&e);
        ch_send(a[0], &e);
        int st_dir2 = -1;
        while (ch_next(&mainc, &m, 10000) && m.type != KDB_T_BATCH_RESULT)
            if (m.type == KDB_T_ZONE_RESULT && strcmp(m.u.zone_result.name, "dir2.test.") == 0) st_dir2 = m.u.zone_result.status;
        CHECK(st_dir2 == KDB_ST_REJECTED && elem_of("default", "dir2.test.") == NULL);

        /* fetch-rate: queries scattered over many zones that are out of memory make the loader read zones at most as fast as the bucket fills (burst = one second of the
         * rate); the others wait in the queue (0.7 P-B, they are not told "not ready") until their deadline (park-timeout, 1.5 s here): every request is either read or dropped */
        static server_config_t cfgR;
        CHECK(parse_named_conf("options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; fetch-rate 10; }; };\n"
                               "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n", &cfgR) == 0);
        CHECK(cfgR.database.fetch_rate == 10);
        atomic_store_explicit(&g_config_db.active, &cfgR, memory_order_release);
        usleep(2500000);                                                          /* (the manager's thread takes the rate; the bucket fills to its burst) */
        int asked = 0, got = 0, failed_wakes = 0;
        unsigned long long is0 = ~0ull, dr0 = ~0ull, rr0 = ~0ull;
        {
            char st[4096];
            size_t sl = db_ingest_status(NULL, NULL, st, sizeof(st));
            const char *p = sl ? strstr(st, " issued=") : NULL;
            is0 = p ? strtoull(p + 8, NULL, 10) : ~0ull;
            p = sl ? strstr(st, " queue_dropped=") : NULL;
            dr0 = p ? strtoull(p + 15, NULL, 10) : ~0ull;
            p = sl ? strstr(st, "refused_by_rate=") : NULL;
            rr0 = p ? strtoull(p + 16, NULL, 10) : ~0ull;
        }
        for (int i = 300; i < 2500 && asked < 60; i++) {
            snprintf(nm, sizeof(nm), "z%04d.test.", i);
            if (dbreg_lookup_entry("default", nm)) continue;                      /* (a zone out of memory) */
            CHECK(park_fetch_request(0, "default", nm, KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
            asked++;
        }
        CHECK(asked == 60);
        int64_t burst_end = mono_ms() + 300;
        while (mono_ms() < burst_end && ch_next(&fetchc, &m, 100) && m.type == KDB_T_FETCH_REQ) {          /* (the burst: the bucket's ten) */
            got++;
            send_failed(f[0], &e, 0, m.u.fetch_req.name, m.u.fetch_req.request_id);       /* (the loader cannot read it: nothing stays in flight) */
        }
        CHECK(got >= 8 && got <= 14);
        while (wake_next(&k, 100)) failed_wakes += k.failed ? 1 : 0;
        CHECK(failed_wakes == got);                                               /* (only the fetches that failed told their workers; nobody was refused) */
        for (int i = 0; i < 600; i++) {                                           /* the rest: a token every 100 ms until park-timeout; what is left is dropped */
            if (ch_next(&fetchc, &m, 20) && m.type == KDB_T_FETCH_REQ) {
                got++;
                send_failed(f[0], &e, 0, m.u.fetch_req.name, m.u.fetch_req.request_id);
            }
            char st[4096];
            size_t sl = db_ingest_status(NULL, NULL, st, sizeof(st));
            const char *p = sl ? strstr(st, " queued=") : NULL;
            if (p && strtoul(p + 8, NULL, 10) == 0 && got >= 15) break;
        }
        while (wake_next(&k, 100)) {}
        printf("  (fetch-rate 10: %d of %d requests were read, the others waited their park-timeout out)\n", got, asked);
        {
            char st[4096];
            size_t sl = db_ingest_status(NULL, NULL, st, sizeof(st));
            const char *p = sl ? strstr(st, " issued=") : NULL;
            unsigned long long is1 = p ? strtoull(p + 8, NULL, 10) : 0;
            p = sl ? strstr(st, " queue_dropped=") : NULL;
            unsigned long long dr1 = p ? strtoull(p + 15, NULL, 10) : 0;
            p = sl ? strstr(st, "refused_by_rate=") : NULL;
            CHECK(is1 - is0 == (unsigned long long)got && (is1 - is0) + (dr1 - dr0) == (unsigned long long)asked);    /* (every request was read or dropped) */
            CHECK(got < asked && dr1 - dr0 >= 20);
            CHECK(p != NULL && strtoull(p + 16, NULL, 10) == rr0);                 /* (nothing was refused for the rate: it waits) */
            CHECK(strstr(st, "fetch: rate=10/s") != NULL);
        }
        atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
        usleep(1300000);                                                          /* (back to the default rate before the fetches that follow) */
        /* r.test. (the hook) and s.test. (asked for least) may be out of memory: the tests that follow start from the two being in memory */
        static const struct { const char *name; uint32_t serial; int64_t sid; } back[] = { { "r.test.", 5, 11 }, { "s.test.", 6, 12 } };
        for (int b = 0; b < 2; b++) {
            if (dbreg_lookup_entry("default", back[b].name)) continue;
            CHECK(park_fetch_request(0, "default", back[b].name, KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
            CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ);
            send_zone(f[0], &e, 0, back[b].name, back[b].serial, m.u.fetch_req.request_id, back[b].sid);
            CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", back[b].name) && !k.failed);
        }
        CHECK(dbreg_lookup_entry("default", "r.test.") != NULL && dbreg_lookup_entry("default", "s.test.") != NULL);
    }

    /* -- answered at once: a view that takes no database zones, a zone the registry does not know, a zone that is in memory */
    CHECK(park_fetch_request(0, "nosuchview", "z.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
    CHECK(wake_next(&k, 5000) && park_key_is(&k, "nosuchview", "z.test.") && k.failed);
    CHECK(park_fetch_request(0, "default", "ghost.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
    CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", "ghost.test.") && k.failed);
    CHECK(park_fetch_request(0, "default", "r.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
    CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", "r.test.") && !k.failed);
    CHECK(!ch_next(&fetchc, &m, 200));                                    /* nothing was asked of the loader */

    /* -- a zone that is not in memory: one FETCH_REQ, a second request for it sends nothing, the answer installs it and wakes */
    /* (evicted as the cache manager does it: the entry goes to the garbage of the snapshot the next delta retires, and is freed when that is drained;
     * its bytes are in the retired total and in "in flight" until then) */
    uint64_t ev0 = dbreg_evictions();
    zone_bytes_t zb0;
    zone_bytes_get(ZBYTES_DB, &zb0);
    CHECK(dbreg_test_evict("default", "r.test."));
    CHECK(dbreg_evictions() == ev0 + 1 && zdir_entry(elem_of("default", "r.test.")) == NULL &&
          atomic_load(&elem_of("default", "r.test.")->state) == ZDIR_ST_ABSENT);
    CHECK(!dbreg_test_evict("default", "r.test."));                       /* (nothing in memory to take out) */
    { const char *why = dbreg_test_evict_why("default", "r.test."), *why2 = dbreg_test_evict_why("default", "nosuch.test.");       /* (karictl evict: the zone is not in memory, or unknown) */
      CHECK(why != NULL && strcmp(why, "no such zone in memory") == 0 && why2 != NULL && strcmp(why2, "no such zone in memory") == 0); }
    for (int i = 0; i < 200 && dbreg_evict_inflight() != 0; i++) usleep(50000);
    CHECK(dbreg_evict_inflight() == 0);                                   /* the delta was published, the snapshot drained, the entry freed */
    {
        zone_bytes_t zb1;
        zone_bytes_get(ZBYTES_DB, &zb1);
        CHECK(zb1.resident + zb1.retired <= zb0.resident + zb0.retired && zb1.resident < zb0.resident);   /* its bytes are gone from both totals */
    }
    CHECK(park_fetch_request(0, "default", "r.test.", KDB_FETCH_PRIO_WARM, KDB_FETCH_FULL));
    CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ);
    uint64_t id1 = m.u.fetch_req.request_id;
    CHECK(id1 != 0 && m.u.fetch_req.view == 0 && strcmp(m.u.fetch_req.name, "r.test.") == 0 && m.u.fetch_req.priority == KDB_FETCH_PRIO_WARM &&
          m.u.fetch_req.mode == KDB_FETCH_FULL && !m.u.fetch_req.has_range);
    CHECK(atomic_load(&elem_of("default", "r.test.")->state) == ZDIR_ST_LOADING);
    CHECK(park_fetch_request(0, "default", "r.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
    CHECK(!ch_next(&fetchc, &m, 300));                                     /* (in flight: no second message) */
    for (int i = 0; i < 100 && dbreg_pending_count() != 0; i++) usleep(50000);
    zone_db_snapshot_t *snap_before = atomic_load(&g_zone_db_active);
    CHECK(dbreg_pending_count() == 0);
    send_zone(f[0], &e, 0, "r.test.", 7, id1, 11);
    CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", "r.test.") && !k.failed);
    /* the element is in the index already (only its data was out of memory): the install queues nothing and publishes no snapshot */
    usleep(300000);
    CHECK(dbreg_pending_count() == 0 && atomic_load(&g_zone_db_active) == snap_before);
    zone_db_entry_t *new_r = zdir_entry(elem_of("default", "r.test."));
    CHECK(new_r != NULL && atomic_load(&new_r->serial) == 7);
    CHECK(atomic_load(&elem_of("default", "r.test.")->state) == ZDIR_ST_RESIDENT);

    /* -- the loader says it cannot read the zone: the worker is told at once, the zone stays out of memory */
    evict("r.test.");
    CHECK(park_fetch_request(0, "default", "r.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
    CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ);
    send_failed(f[0], &e, 0, "r.test.", m.u.fetch_req.request_id);
    CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", "r.test.") && k.failed);
    CHECK(zdir_entry(elem_of("default", "r.test.")) == NULL && atomic_load(&elem_of("default", "r.test.")->state) == ZDIR_ST_ABSENT);
    /* 0.8: "no such zone" (source id 0) says nothing of its data; with the id of the zone it was read and refused: refused, until a body comes that is good */
    CHECK(!dbreg_is_refused("default", "r.test."));
    CHECK(park_fetch_request(0, "default", "r.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
    CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ);
    send_failed_id(f[0], &e, 0, "r.test.", m.u.fetch_req.request_id, 11, "CNAME and other data");
    CHECK(wake_next(&k, 5000) && k.failed);
    CHECK(dbreg_is_refused("default", "r.test.") && atomic_load(&elem_of("default", "r.test.")->state) == ZDIR_ST_REFUSED);
    CHECK(park_fetch_request(0, "default", "r.test.", KDB_FETCH_PRIO_BACKGROUND, KDB_FETCH_FULL));
    CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ);
    send_zone(f[0], &e, 0, "r.test.", 7, m.u.fetch_req.request_id, 11);
    CHECK(wake_next(&k, 5000) && !k.failed && zdir_entry(elem_of("default", "r.test.")) != NULL && !dbreg_is_refused("default", "r.test."));
    evict("r.test.");

    /* -- B2 W3, dbstatus "fetchq:": the loader's "busy" reply is told from other failures; a fetch that is installed lands in the histogram; none is in flight at rest */
    {
        const unsigned long long busy0 = fq_field("loader_busy", 0), peak0 = fq_field("peak", 0), h0 = fq_field("hist", 0) + fq_field("hist", 1) + fq_field("hist", 2) + fq_field("hist", 3) + fq_field("hist", 4);
        CHECK(busy0 != ~0ull && peak0 != ~0ull && fq_field("table_full", 0) != ~0ull && fq_field("ring_dropped", 0) != ~0ull && fq_field("park_full", 0) != ~0ull &&
              fq_field("park_timeout", 0) != ~0ull && fq_field("ingest_busy", 0) != ~0ull && fq_field("hist", 4) != ~0ull);
        CHECK(park_fetch_request(0, "default", "r.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));        /* (r.test. is out of memory after the failure above) */
        CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ);
        send_failed_why(f[0], &e, 0, "r.test.", m.u.fetch_req.request_id, KDB_FETCH_BUSY_REASON);
        CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", "r.test.") && !k.failed && k.ask == PARK_ASK_DROP);       /* (0.7: busy is overload: the queries that wait are dropped and counted, not answered SERVFAIL) */
        CHECK(fq_field("loader_busy", 0) == busy0 + 1);                                 /* (counted) */
        CHECK(fq_field("peak", 0) >= 1 && fq_field("in_flight", 0) == 0);
        CHECK(park_fetch_request(0, "default", "r.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
        CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ);
        send_failed(f[0], &e, 0, "r.test.", m.u.fetch_req.request_id);                   /* another failure: not "busy" */
        CHECK(wake_next(&k, 5000) && k.failed);
        CHECK(fq_field("loader_busy", 0) == busy0 + 1 && fq_field("hist", 0) + fq_field("hist", 1) + fq_field("hist", 2) + fq_field("hist", 3) + fq_field("hist", 4) == h0);   /* (failed fetches are not in the histogram) */
        CHECK(park_fetch_request(0, "default", "r.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
        CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ);
        send_zone(f[0], &e, 0, "r.test.", 7, m.u.fetch_req.request_id, 11);
        CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", "r.test.") && !k.failed);
        CHECK(fq_field("hist", 0) + fq_field("hist", 1) + fq_field("hist", 2) + fq_field("hist", 3) + fq_field("hist", 4) == h0 + 1 && fq_field("in_flight", 0) == 0);
    }

    /* -- a profile (settings text) comes before the zone on the fetch stream, which has its own profile table (that of the batches is not
     *    shared): the zone is installed with those settings */
    evict("r.test.");
    CHECK(park_fetch_request(0, "default", "r.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
    CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ);
    uint64_t id_prof = m.u.fetch_req.request_id;
    kdb_enc_begin(&e, KDB_T_PROFILE);
    kdb_enc_str(&e, 1, "p1"); kdb_enc_str(&e, 2, "ixfr-history 7;");
    kdb_enc_end(&e);
    ch_send(f[0], &e);
    {
        zone_image_t *img = zi_zone("r.test.", 8, NULL, NULL, 0);
        zi_zone_msgs(&e, 0, "r.test.", 11, 8, img, id_prof, NULL, "p1", 0, 9);
        zone_image_free(img);
        ch_send(f[0], &e);
    }
    CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", "r.test.") && !k.failed);
    CHECK(zdir_entry(elem_of("default", "r.test.")) != NULL && atomic_load(&zdir_entry(elem_of("default", "r.test."))->serial) == 8);
    /* a profile the fetch stream never sent is refused for its zone: the zone is not installed and the worker is told */
    evict("r.test.");
    CHECK(park_fetch_request(0, "default", "r.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
    CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ);
    {
        zone_image_t *img = zi_zone("r.test.", 9, NULL, NULL, 0);
        zi_zone_msgs(&e, 0, "r.test.", 11, 9, img, m.u.fetch_req.request_id, NULL, "p2", 0, 9);
        zone_image_free(img);
        ch_send(f[0], &e);
    }
    CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", "r.test.") && k.failed);
    CHECK(zdir_entry(elem_of("default", "r.test.")) == NULL);
    /* the profiles are valid for the zone that follows them (0.7 review): p1, sent before an earlier zone, is not there for the next one (it is refused, never given an old text) ... */
    CHECK(park_fetch_request(0, "default", "r.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
    CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ);
    {
        zone_image_t *img = zi_zone("r.test.", 9, NULL, NULL, 0);
        zi_zone_msgs(&e, 0, "r.test.", 11, 9, img, m.u.fetch_req.request_id, NULL, "p1", 0, 9);
        zone_image_free(img);
        ch_send(f[0], &e);
    }
    CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", "r.test.") && k.failed);
    CHECK(zdir_entry(elem_of("default", "r.test.")) == NULL);
    /* ... and so the bound of the profile table (4096 names) is per zone, not for the life of the stream: more than 4096 zones, each with a profile of its own name, keep the stream open */
    zone_image_t *uimg = zi_zone("u.test.", 3, NULL, NULL, 0);
    for (int i = 0; i < 4200; i++) {
        char pn[24];
        snprintf(pn, sizeof(pn), "q%d", i);
        kdb_enc_begin(&e, KDB_T_PROFILE);
        kdb_enc_str(&e, 1, pn); kdb_enc_str(&e, 2, "notify no;");
        kdb_enc_end(&e);
        ch_send(f[0], &e);
        zi_zone_msgs(&e, 0, "u.test.", 3, 3, uimg, 424240, NULL, pn, 0, 9);  /* (a request id that is not in flight: the zone is read through and thrown away) */
        ch_send(f[0], &e);
    }
    zone_image_free(uimg);
    CHECK(park_fetch_request(0, "default", "r.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
    CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ);                    /* (the fetch stream is still the Backend's: a request goes out on it) */
    send_zone(f[0], &e, 0, "r.test.", 9, m.u.fetch_req.request_id, 11);
    CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", "r.test.") && !k.failed);
    evict("r.test.");

    /* -- a zone nobody asked for (a request id that is not in flight, and a request that wanted a summary) is thrown away */
    send_zone(f[0], &e, 0, "u.test.", 3, 424242, 99);
    send_zone(f[0], &e, 0, "s.test.", 66, 7777, 12);
    CHECK(!wake_next(&k, 300));
    CHECK(dbreg_lookup_entry("default", "u.test.") == NULL);
    zone_db_entry_t *s_entry = dbreg_lookup_entry("default", "s.test.");
    CHECK(s_entry != NULL && atomic_load(&s_entry->serial) == 6);

    /* -- a summary: the element that has no data takes the serial and the SOA timers */
    CHECK(park_fetch_request(0, "default", "r.test.", KDB_FETCH_PRIO_BACKGROUND, KDB_FETCH_SUMMARY));
    CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ && m.u.fetch_req.mode == KDB_FETCH_SUMMARY && m.u.fetch_req.priority == KDB_FETCH_PRIO_BACKGROUND);
    send_summary(f[0], &e, 0, "r.test.", 9, m.u.fetch_req.request_id, 11);
    CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", "r.test.") && !k.failed);
    dbreg_info_t inf;
    CHECK(dbreg_find_info("default", "r.test.", &inf, 1) == 1 && !inf.has_entry && inf.serial == 9 && inf.refresh == 1111);
    CHECK(zdir_entry(elem_of("default", "r.test.")) == NULL);
    /* a full answer to a summary request is not what was asked: thrown away */
    CHECK(park_fetch_request(0, "default", "r.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_SUMMARY));
    CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ);
    uint64_t id_sum = m.u.fetch_req.request_id;
    send_zone(f[0], &e, 0, "r.test.", 10, id_sum, 11);
    CHECK(zdir_entry(elem_of("default", "r.test.")) == NULL);
    send_summary(f[0], &e, 0, "r.test.", 10, id_sum, 11);
    CHECK(wake_next(&k, 5000) && !k.failed);

    /* -- a summary whose timers are above 2147483647 stores the value a zone in memory has (parse_ttl_value rounds it down, RFC 8767 4) */
    CHECK(park_fetch_request(0, "default", "r.test.", KDB_FETCH_PRIO_BACKGROUND, KDB_FETCH_SUMMARY));
    CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ);
    {
        uint8_t dig0[KDB_DIGEST_LEN] = { 0 };
        kdb_enc_begin(&e, KDB_T_ZONE_BEGIN);
        kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, "r.test."); kdb_enc_i64(&e, 3, 11); kdb_enc_u8(&e, 4, KDB_ZK_PRIMARY);
        kdb_enc_u32(&e, 5, 12); kdb_enc_u32(&e, 6, KDB_ZF_SUMMARY); kdb_enc_u64(&e, 7, 0); kdb_enc_bytes(&e, 8, dig0, sizeof(dig0));
        kdb_enc_u64(&e, 11, m.u.fetch_req.request_id); kdb_enc_u32(&e, 12, 4000000000u); kdb_enc_u32(&e, 13, 3000000000u); kdb_enc_u32(&e, 14, 7);
        kdb_enc_end(&e);
        kdb_enc_begin(&e, KDB_T_ZONE_END);
        kdb_enc_u64(&e, 1, 0);
        kdb_enc_end(&e);
        ch_send(f[0], &e);
    }
    CHECK(wake_next(&k, 5000) && !k.failed);
    CHECK(dbreg_find_info("default", "r.test.", &inf, 1) == 1 && !inf.has_entry && inf.serial == 12 && inf.refresh == 2147483647u);
    CHECK(elem_of("default", "r.test.")->retry == 2147483647u && elem_of("default", "r.test.")->expire == 7);

    /* -- zone transfers of zones that are out of memory (D1a step 7, design 7, 12-6): db_ingest_xfr_await() asks for the zone through the slots of
     *    park_fetch_request_any() and returns the entry held for the transfer (xfr_entry_hold()).   A zone it brought is marked evict-next (and XFRLOAD)
     *    unless it is pinned, was changed by an UPDATE or is asked for more often than the zones the manager took out; queries drop the mark.  The
     *    manager (a limit far above the zones in memory: no pressure) takes a marked zone out as soon as the transfer has ended. */
    {
        static server_config_t cfgX;
        CHECK(parse_named_conf("options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; "
                               "transfer-fetch-timeout 1500; }; };\n"
                               "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n", &cfgX) == 0);
        CHECK(cfgX.database.transfer_fetch_timeout_ms == 1500);
        cfgX.database.memory_limit = 1ull << 40;
        atomic_store_explicit(&g_config_db.active, &cfgX, memory_order_release);
        usleep(1400000);                                                       /* (the manager's thread takes the limit and the timeout) */
        zdir_elem_t *xe = elem_of("default", "r.test.");
        CHECK(xe != NULL && zdir_entry(xe) == NULL);
        dbreg_cache_stats_t cs0, cs1;
        {                                                                       /* the NOTIFYs the earlier parts queued are taken, and the zones whose NOTIFY did not fit are queued (the control thread's sweep): a zone that waits for the sweep is not taken out of memory */
            char dqv[KARIDNS_VIEW_NAME_MAX], dqz[256];
            for (int i = 0; i < 4; i++) {
                while (dbreg_notify_pop(dqv, sizeof(dqv), dqz, sizeof(dqz))) {}
                dbreg_notify_sweep();
            }
            while (dbreg_notify_pop(dqv, sizeof(dqv), dqz, sizeof(dqz))) {}
        }
        dbreg_cache_stats(&cs0);
        char st[4096];
        size_t sl = db_ingest_status(NULL, NULL, st, sizeof(st));
        CHECK(sl > 0 && strstr(st, "issued=") != NULL && strstr(st, "transfers of zones out of memory: waited=") != NULL && strstr(st, "timeout=1500ms") != NULL);

        /* a zone that is in memory: the transfer is counted at once and nothing is asked for */
        {
            zone_db_entry_t *sen = dbreg_lookup_entry("default", "s.test.");
            await_t A = { elem_of("default", "s.test."), NULL, 0, 0 };
            CHECK(sen != NULL && A.el != NULL);
            await_thread(&A);
            CHECK(A.res == sen && atomic_load(&sen->active_axfr) == 1 && atomic_load(&sen->snapshot_refs) == 2 && A.t1 - A.t0 < 100);   /* (R11: and a reference of its own) */
            xfr_entry_release(sen);
            CHECK(!ch_next(&fetchc, &m, 100));
        }

        /* the zone is read, marked, held by the transfer, and taken out when the transfer ends */
        await_t A = { xe, NULL, 0, 0 };
        pthread_t th;
        CHECK(pthread_create(&th, NULL, await_thread, &A) == 0);
        CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, "r.test.") == 0 && m.u.fetch_req.mode == KDB_FETCH_FULL &&
              m.u.fetch_req.priority == KDB_FETCH_PRIO_QUERY);
        send_zone(f[0], &e, 0, "r.test.", 12, m.u.fetch_req.request_id, 11);
        pthread_join(th, NULL);
        CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", "r.test.") && !k.failed);
        CHECK(A.res != NULL && A.res == zdir_entry(xe) && atomic_load(&A.res->active_axfr) == 1 && atomic_load(&A.res->serial) == 12);
        CHECK((elem_flags("r.test.") & (ZDIR_F_EVICT_NEXT | ZDIR_F_XFRLOAD)) == (ZDIR_F_EVICT_NEXT | ZDIR_F_XFRLOAD));
        dbreg_cache_stats(&cs1);
        CHECK(cs1.xfr[DBREG_XFR_WAITED] == cs0.xfr[DBREG_XFR_WAITED] + 1 && cs1.xfr[DBREG_XFR_LOADED] == cs0.xfr[DBREG_XFR_LOADED] + 1 &&
              cs1.xfr_marked == cs0.xfr_marked + 1 && cs1.xfr[DBREG_XFR_FAILED] == cs0.xfr[DBREG_XFR_FAILED]);
        usleep(600000);                                                        /* (the manager sees the mark and a transfer that holds the zone) */
        CHECK(zdir_entry(xe) == A.res && !dbreg_test_evict("default", "r.test."));
        { const char *why = dbreg_test_evict_why("default", "r.test.");        /* (karictl evict says what holds the zone: the transfer, not "no such zone in memory") */
          CHECK(why != NULL && strstr(why, "zone transfer") != NULL && strstr(why, "no such zone") == NULL); }
        uint64_t ev0 = dbreg_evictions();
        xfr_entry_release(A.res);
        for (int i = 0; i < 100 && zdir_entry(xe) != NULL; i++) usleep(30000);
        CHECK(zdir_entry(xe) == NULL && dbreg_evictions() == ev0 + 1);         /* (taken out first: no pressure, nothing else to compare with) */
        CHECK(atomic_load(&xe->state) == ZDIR_ST_ABSENT);
        for (int i = 0; i < 200 && dbreg_evict_inflight() != 0; i++) usleep(50000);

        /* a zone that queries ask for more often than the zones taken out last is not marked */
        atomic_store(&xe->freq, 50);
        A.res = NULL;
        CHECK(pthread_create(&th, NULL, await_thread, &A) == 0);
        CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ);
        send_zone(f[0], &e, 0, "r.test.", 12, m.u.fetch_req.request_id, 11);
        pthread_join(th, NULL);
        CHECK(wake_next(&k, 5000) && !k.failed);
        CHECK(A.res != NULL && (elem_flags("r.test.") & (ZDIR_F_EVICT_NEXT | ZDIR_F_XFRLOAD)) == 0);
        dbreg_cache_stats(&cs1);
        CHECK(cs1.xfr_marked == cs0.xfr_marked + 1 && cs1.xfr[DBREG_XFR_LOADED] == cs0.xfr[DBREG_XFR_LOADED] + 2);
        xfr_entry_release(A.res);
        usleep(600000);
        CHECK(zdir_entry(xe) == A.res);                                         /* (it stays: GDSF only) */
        CHECK(dbreg_test_evict("default", "r.test."));
        atomic_store(&xe->freq, 0);
        for (int i = 0; i < 200 && dbreg_evict_inflight() != 0; i++) usleep(50000);

        /* queries that ask for the zone while the transfer runs drop the mark (the entry's query counter, as the cache manager sees it) */
        A.res = NULL;
        CHECK(pthread_create(&th, NULL, await_thread, &A) == 0);
        CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ);
        send_zone(f[0], &e, 0, "r.test.", 12, m.u.fetch_req.request_id, 11);
        pthread_join(th, NULL);
        CHECK(wake_next(&k, 5000) && !k.failed);
        CHECK(A.res != NULL && (elem_flags("r.test.") & ZDIR_F_XFRLOAD));
        atomic_store(&A.res->ctr[ZCTR_QUERIES], (uint32_t)(7));
        for (int i = 0; i < 100 && (elem_flags("r.test.") & (ZDIR_F_XFRLOAD | ZDIR_F_EVICT_NEXT)); i++) usleep(30000);
        CHECK((elem_flags("r.test.") & (ZDIR_F_XFRLOAD | ZDIR_F_EVICT_NEXT)) == 0);
        xfr_entry_release(A.res);
        usleep(700000);
        CHECK(zdir_entry(xe) == A.res);                                         /* (a zone the queries use is not taken out because a transfer read it) */
        CHECK(dbreg_test_evict("default", "r.test."));
        for (int i = 0; i < 200 && dbreg_evict_inflight() != 0; i++) usleep(50000);

        /* pinned, changed by an UPDATE: never marked */
        {
            zone_db_entry_t *pe = dbreg_lookup_entry("default", "pin.test.");
            CHECK(pe != NULL && (elem_flags("pin.test.") & ZDIR_F_PIN));
            dbreg_cache_stats(&cs1);
            uint64_t m0 = cs1.xfr_marked;
            dbreg_xfr_loaded("default", "pin.test.");
            zone_db_entry_t *se = dbreg_lookup_entry("default", "s.test.");
            CHECK(se != NULL);
            atomic_store(&se->updated, true);
            dbreg_xfr_loaded("default", "s.test.");
            atomic_store(&se->updated, false);
            dbreg_xfr_loaded("default", "ghost.test.");                         /* (no such zone) */
            dbreg_xfr_loaded("nosuchview", "s.test.");
            dbreg_cache_stats(&cs1);
            CHECK(cs1.xfr_marked == m0 && (elem_flags("pin.test.") & (ZDIR_F_EVICT_NEXT | ZDIR_F_XFRLOAD)) == 0 &&
                  (elem_flags("s.test.") & (ZDIR_F_EVICT_NEXT | ZDIR_F_XFRLOAD)) == 0);
        }

        /* D1a step 8: a zone that only a background fetch brought is marked BGLOAD, not EVICT_NEXT: the first to go under memory pressure, but it stays while
         * there is room (a zone that only a transfer brought is taken out at once, above); a query that is answered from it drops the mark */
        {
            dbreg_cache_stats(&cs1);
            uint64_t mb0 = cs1.xfr_marked;
            atomic_store(&xe->freq, 0);                                            /* (the queries of the block above are in its frequency) */
            CHECK(park_fetch_request(0, "default", "r.test.", KDB_FETCH_PRIO_BACKGROUND, KDB_FETCH_FULL));
            CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ && m.u.fetch_req.mode == KDB_FETCH_FULL &&
                  m.u.fetch_req.priority == KDB_FETCH_PRIO_BACKGROUND);
            send_zone(f[0], &e, 0, "r.test.", 12, m.u.fetch_req.request_id, 11);
            CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", "r.test.") && !k.failed);
            CHECK(zdir_entry(xe) != NULL && (elem_flags("r.test.") & (ZDIR_F_BGLOAD | ZDIR_F_EVICT_NEXT | ZDIR_F_XFRLOAD)) == ZDIR_F_BGLOAD);
            dbreg_cache_stats(&cs1);
            CHECK(cs1.xfr_marked == mb0 + 1);
            dbreg_bg_loaded("default", "r.test.");                                 /* (marked already: counted once) */
            dbreg_cache_stats(&cs1);
            CHECK(cs1.xfr_marked == mb0 + 1);
            uint64_t evb = dbreg_evictions();
            usleep(700000);                                                        /* (several rounds of the manager: no pressure) */
            CHECK(zdir_entry(xe) != NULL && dbreg_evictions() == evb && (elem_flags("r.test.") & ZDIR_F_BGLOAD));
            CHECK(dbreg_test_evict("default", "r.test."));
            for (int i = 0; i < 200 && dbreg_evict_inflight() != 0; i++) usleep(50000);
        }

        /* D1a review 7c: a zone that a query loaded (the woken query was answered: the entry has counted it) is no transfer-only read, even when the transfer asked
         * for it as well: a transfer that finds the zone in memory marks nothing (the wait of a transfer is shared with the parked queries) */
        {
            CHECK(park_fetch_request(0, "default", "r.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
            CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ);
            send_zone(f[0], &e, 0, "r.test.", 12, m.u.fetch_req.request_id, 11);
            CHECK(wake_next(&k, 5000) && !k.failed);
            zone_db_entry_t *qe = zdir_entry(xe);
            CHECK(qe != NULL);
            if (qe) atomic_store(&qe->ctr[ZCTR_QUERIES], (uint32_t)(3));                      /* (the query that woke it was answered) */
            dbreg_cache_stats(&cs1);
            uint64_t mk0 = cs1.xfr_marked;
            zone_db_entry_t *ae = dbreg_xfr_acquire(xe);                                   /* (the transfer finds the zone in memory) */
            dbreg_xfr_loaded("default", "r.test.");
            dbreg_cache_stats(&cs1);
            CHECK(ae == qe && cs1.xfr_marked == mk0 && (elem_flags("r.test.") & (ZDIR_F_EVICT_NEXT | ZDIR_F_XFRLOAD)) == 0);
            if (ae) xfr_entry_release(ae);
            usleep(500000);
            CHECK(zdir_entry(xe) == qe);                                                  /* (and the manager leaves it) */
            CHECK(dbreg_test_evict("default", "r.test."));
            for (int i = 0; i < 200 && dbreg_evict_inflight() != 0; i++) usleep(50000);
        }

        /* the fetch fails (the loader cannot read the zone) and is asked for again until the time is up: nothing is left counted in active_axfr */
        {
            dbreg_cache_stats(&cs0);
            A.res = (zone_db_entry_t *)1;
            CHECK(pthread_create(&th, NULL, await_thread, &A) == 0);
            int asked = 0;
            while (ch_next(&fetchc, &m, 400) && m.type == KDB_T_FETCH_REQ) {
                asked++;
                send_failed(f[0], &e, 0, "r.test.", m.u.fetch_req.request_id);
            }
            pthread_join(th, NULL);
            while (wake_next(&k, 100)) CHECK(k.failed);
            printf("  (a transfer whose fetch fails: %d requests in %lld ms)\n", asked, (long long)(A.t1 - A.t0));
            CHECK(A.res == NULL && A.t1 - A.t0 >= 1400 && A.t1 - A.t0 < 3500 && asked >= 3);   /* (it asks again every 100 ms while nothing is on its way) */
            dbreg_cache_stats(&cs1);
            CHECK(cs1.xfr[DBREG_XFR_FAILED] == cs0.xfr[DBREG_XFR_FAILED] + 1 && cs1.xfr[DBREG_XFR_LOADED] == cs0.xfr[DBREG_XFR_LOADED]);
            CHECK(zdir_entry(xe) == NULL && atomic_load(&xe->state) == ZDIR_ST_ABSENT);
            /* a zone with no usable version (state ERROR): no time spent and no request */
            atomic_store(&xe->state, ZDIR_ST_ERROR);
            await_thread(&A);
            CHECK(A.res == NULL && A.t1 - A.t0 < 300 && !ch_next(&fetchc, &m, 200));
            atomic_store(&xe->state, ZDIR_ST_ABSENT);
        }
        {
            sl = db_ingest_status(NULL, NULL, st, sizeof(st));
            const char *p = sl ? strstr(st, "issued=") : NULL;
            CHECK(p != NULL && strtoull(p + 7, NULL, 10) > 0);
        }
        /* -- D1a step 7: the NOTIFY of a zone whose data is out of memory.  A summary of a zone the directory knew with another serial queues (view, zone) for
         *    the control thread once the apex of the new version is here (the loader's addresses of the NS hosts outside the zone are kept with the apex when the
         *    zone sends NOTIFY to its NS hosts); a zone seen for the first time, or the same serial again, queues nothing; the body of a zone that was out of memory
         *    with another serial than the directory had queues it too (dns_db_install.c sends no NOTIFY for an entry that is new) */
        {
            char qv[KARIDNS_VIEW_NAME_MAX], qz[256];
            uint64_t nq0, nd0, nq1, nd1;
            while (dbreg_notify_pop(qv, sizeof(qv), qz, sizeof(qz))) {}                 /* (what the earlier parts of this test queued: summaries with new serials) */
            dbreg_notify_stats(&nq0, &nd0);
            static const struct { uint32_t serial; uint8_t nidx; const char *notify; int want_queue; int want_naddr; const char *what; } steps[] = {
                { 5, 1, "", 0, 24, "a zone seen for the first time: no NOTIFY, the addresses are kept (24 octets: an A and an AAAA record)" },
                { 6, 1, "", 1, 24, "a new serial: queued once the apex of the new version is here" },
                { 6, 1, "", 0, 24, "the same serial again: nothing" },
                { 7, 0, "", 1, 0, "an address list for a name inside the zone (the glue's): the list is left out, the apex stays" },
                { 8, 1, "notify explicit;", 1, 0, "notify explicit: no NS addresses are kept (the NS hosts are not notified)" },
                { 9, 1, "notify no;", 1, -1, "notify no: no apex (the control thread sends nothing)" },
            };
            for (size_t si = 0; si < sizeof(steps) / sizeof(steps[0]); si++) {
                /* (one configuration per step: the active one is read by the ingest threads at any time, so the next step must not parse into it) */
                static server_config_t cfgNs[sizeof(steps) / sizeof(steps[0])];
                server_config_t *cfgN = &cfgNs[si];
                char txt[600];
                snprintf(txt, sizeof(txt), "options { %s database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; }; };\n"
                         "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n", steps[si].notify);
                CHECK(parse_named_conf(txt, cfgN) == 0);
                cfgN->database.memory_limit = 1ull << 40;
                cfgN->database.transfer_fetch_timeout_ms = 1500;
                atomic_store_explicit(&g_config_db.active, cfgN, memory_order_release);
                kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);
                kdb_enc_u64(&e, 1, 40 + si); kdb_enc_u8(&e, 2, KDB_BATCH_DIFF); kdb_enc_u64(&e, 3, 0);
                kdb_enc_end(&e);
                ch_send(a[0], &e);
                send_notify_zone(a[0], &e, 0, "nt.test.", steps[si].serial, 7001, steps[si].nidx);
                kdb_enc_begin(&e, KDB_T_BATCH_END);
                kdb_enc_u64(&e, 1, 40 + si); kdb_enc_u32(&e, 2, 1); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0);
                kdb_enc_end(&e);
                ch_send(a[0], &e);
                int rst = -1;
                while (ch_next(&mainc, &m, 10000) && m.type != KDB_T_BATCH_RESULT)
                    if (m.type == KDB_T_ZONE_RESULT) rst = m.u.zone_result.status;
                CHECK(rst == KDB_ST_APPLIED);
                dbreg_notify_stats(&nq1, &nd1);
                CHECK(nq1 == nq0 + (uint64_t)steps[si].want_queue && nd1 == nd0);
                nq0 = nq1;
                if (steps[si].want_queue) {
                    CHECK(dbreg_notify_pop(qv, sizeof(qv), qz, sizeof(qz)) && strcmp(qv, "default") == 0 && strcmp(qz, "nt.test.") == 0);
                }
                CHECK(!dbreg_notify_pop(qv, sizeof(qv), qz, sizeof(qz)));
                zdir_elem_t *ne = elem_of("default", "nt.test.");
                const zdir_apex_t *nap = ne ? atomic_load(&ne->apex) : NULL;
                CHECK(ne != NULL && zdir_entry(ne) == NULL && ne->serial == steps[si].serial);
                if (steps[si].want_naddr < 0) {
                    CHECK(nap == NULL);
                } else {
                    CHECK(nap != NULL && nap->serial == steps[si].serial && nap->n_ns == 2 && nap->glue_len == 10 && nap->naddr_len == steps[si].want_naddr);
                    if (nap && steps[si].want_naddr == 24) {
                        const uint8_t *np = nap->data + nap->mname_len + nap->rname_len + nap->ns_len + nap->glue_len;
                        static const uint8_t want[24] = { 1, 1, 192, 0, 2, 77, 1, 28, 0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x77 };
                        CHECK(memcmp(np, want, 24) == 0);
                    }
                }
                printf("  (%s)\n", steps[si].what);
            }
            /* the body of a zone that is out of memory, with another serial than the directory had: the entry that is installed is new (no NOTIFY from the install),
             * so the registry queues the zone; the same serial queues nothing */
            atomic_store_explicit(&g_config_db.active, &cfgX, memory_order_release);
            usleep(300000);
            CHECK(zdir_entry(xe) == NULL && xe->serial == 12);
            CHECK(park_fetch_request(0, "default", "r.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
            CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ);
            send_zone(f[0], &e, 0, "r.test.", 12, m.u.fetch_req.request_id, 11);
            CHECK(wake_next(&k, 5000) && !k.failed);
            dbreg_notify_stats(&nq1, &nd1);
            CHECK(zdir_entry(xe) != NULL && nq1 == nq0 && !dbreg_notify_pop(qv, sizeof(qv), qz, sizeof(qz)));
            CHECK(dbreg_test_evict("default", "r.test."));
            for (int i = 0; i < 200 && dbreg_evict_inflight() != 0; i++) usleep(50000);
            CHECK(park_fetch_request(0, "default", "r.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
            CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ);
            send_zone(f[0], &e, 0, "r.test.", 13, m.u.fetch_req.request_id, 11);              /* (the loader has a newer version than the directory) */
            CHECK(wake_next(&k, 5000) && !k.failed);
            dbreg_notify_stats(&nq1, &nd1);
            CHECK(zdir_entry(xe) != NULL && nq1 == nq0 + 1 && dbreg_notify_pop(qv, sizeof(qv), qz, sizeof(qz)) && strcmp(qz, "r.test.") == 0);
            CHECK(dbreg_test_evict("default", "r.test."));
            for (int i = 0; i < 200 && dbreg_evict_inflight() != 0; i++) usleep(50000);
            /* D1a review 7c: the apex that has the addresses of NS hosts outside the zone stays when the data of its version is installed (they cannot be made from the
             * image), so a zone taken out of memory again keeps them; the apex of another version goes; a zone whose NOTIFY waits in the ring is not taken out of memory
             * (the apex made from the image has no such addresses) */
            {
                kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);
                kdb_enc_u64(&e, 1, 60); kdb_enc_u8(&e, 2, KDB_BATCH_DIFF); kdb_enc_u64(&e, 3, 0);
                kdb_enc_end(&e);
                ch_send(a[0], &e);
                send_notify_zone(a[0], &e, 0, "nk.test.", 3, 7002, 1);
                kdb_enc_begin(&e, KDB_T_BATCH_END);
                kdb_enc_u64(&e, 1, 60); kdb_enc_u32(&e, 2, 1); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0);
                kdb_enc_end(&e);
                ch_send(a[0], &e);
                while (ch_next(&mainc, &m, 10000) && m.type != KDB_T_BATCH_RESULT) {}
                zdir_elem_t *ke = elem_of("default", "nk.test.");
                const zdir_apex_t *kap0 = ke ? atomic_load(&ke->apex) : NULL;
                CHECK(kap0 != NULL && kap0->serial == 3 && kap0->naddr_len == 24);
                CHECK(park_fetch_request(0, "default", "nk.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
                CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ);
                send_zone(f[0], &e, 0, "nk.test.", 3, m.u.fetch_req.request_id, 7002);
                CHECK(wake_next(&k, 5000) && !k.failed);
                CHECK(ke && zdir_entry(ke) != NULL && atomic_load(&ke->apex) == kap0);                 /* (the data of the version is here: the block stays) */
                CHECK(dbreg_test_evict("default", "nk.test."));
                for (int i = 0; i < 200 && dbreg_evict_inflight() != 0; i++) usleep(50000);
                CHECK(ke && zdir_entry(ke) == NULL && atomic_load(&ke->apex) == kap0 && kap0->naddr_len == 24);   /* (taken out again: the addresses are still there) */
                while (dbreg_notify_pop(qv, sizeof(qv), qz, sizeof(qz))) {}
                CHECK(park_fetch_request(0, "default", "nk.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
                CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ);
                send_zone(f[0], &e, 0, "nk.test.", 4, m.u.fetch_req.request_id, 7002);                 /* (the loader has a newer version than the directory) */
                CHECK(wake_next(&k, 5000) && !k.failed);
                CHECK(ke && zdir_entry(ke) != NULL && atomic_load(&ke->apex) == NULL);                  /* (another version: the block went) */
                CHECK(!dbreg_test_evict("default", "nk.test."));                                        /* (its NOTIFY is in the ring) */
                CHECK(dbreg_notify_pop(qv, sizeof(qv), qz, sizeof(qz)) && strcmp(qz, "nk.test.") == 0);
                /* a zone whose NOTIFY waits for the sweep (NOTIFY_DEFER, not in the ring) is not taken out of memory meanwhile: the apex made from the image would lack the
                 * addresses of the NS hosts that only the loader's summary has */
                ke->flags |= ZDIR_F_NOTIFY_DEFER;
                CHECK(!dbreg_test_evict("default", "nk.test."));
                ke->flags &= (uint16_t)~ZDIR_F_NOTIFY_DEFER;
                CHECK(dbreg_test_evict("default", "nk.test."));
                for (int i = 0; i < 200 && dbreg_evict_inflight() != 0; i++) usleep(50000);
                const zdir_apex_t *kap1 = ke ? atomic_load(&ke->apex) : NULL;
                CHECK(kap1 != NULL && kap1->serial == 4 && kap1->naddr_len == 0);                       /* (made from the image) */
            }
            /* D1a review 7c: more zones change than the ring holds (1024): none is lost.  The ones that did not fit are marked and the control thread's sweep
             * queues them as the ring is emptied; every zone is queued once */
            {
                enum { NB = 1300 };
                static unsigned char got_z[NB];
                char onm[40];
                uint64_t oq0, od0, oq1, od1;
                while (dbreg_notify_pop(qv, sizeof(qv), qz, sizeof(qz))) {}
                dbreg_notify_stats(&oq0, &od0);
                for (int pass = 1; pass <= 2; pass++) {
                    kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);
                    kdb_enc_u64(&e, 1, 70 + pass); kdb_enc_u8(&e, 2, KDB_BATCH_DIFF); kdb_enc_u64(&e, 3, 0);
                    kdb_enc_end(&e);
                    ch_send(a[0], &e);
                    for (int i = 0; i < NB; i++) {
                        snprintf(onm, sizeof(onm), "ov%04d.test.", i);
                        send_notify_zone(a[0], &e, 0, onm, (uint32_t)pass, 8000 + i, 1);
                    }
                    kdb_enc_begin(&e, KDB_T_BATCH_END);
                    kdb_enc_u64(&e, 1, 70 + pass); kdb_enc_u32(&e, 2, NB); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0);
                    kdb_enc_end(&e);
                    ch_send(a[0], &e);
                    int nr = 0;
                    while (ch_next(&mainc, &m, 20000) && m.type != KDB_T_BATCH_RESULT) nr++;
                    CHECK(nr == NB);
                }
                dbreg_notify_stats(&oq1, &od1);
                CHECK(oq1 - oq0 == 1024 && od1 - od0 == NB - 1024);                    /* (1024 queued, the others deferred: marked, not forgotten) */
                int popped = 0, dup = 0;
                for (int round = 0; round < 30 && popped < NB; round++) {
                    if (round > 0) dbreg_notify_sweep();                                 /* (the control thread, every tick) */
                    while (dbreg_notify_pop(qv, sizeof(qv), qz, sizeof(qz))) {
                        int idx = -1;
                        if (sscanf(qz, "ov%d.test.", &idx) == 1 && idx >= 0 && idx < NB) {
                            if (got_z[idx]++) dup++;
                            popped++;
                        }
                    }
                }
                CHECK(popped == NB && dup == 0);
                dbreg_notify_sweep(); dbreg_notify_sweep();
                CHECK(!dbreg_notify_pop(qv, sizeof(qv), qz, sizeof(qz)));              /* (and nothing more: the sweep is idle again) */
            }
        }
        /* back to the configuration the tests that follow expect */
        atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
        usleep(1300000);
    }

    /* -- a fetch the loader never answers is given up (the test shortens the 30 s): the workers are told it failed, the zone can be asked for
     *    again, and the answer that comes too late is thrown away */
    g_ing_fetch_timeout_ms = 150;
    const int64_t was_gone = &g_ing_fetch_gone_ms != NULL ? atomic_load(&g_ing_fetch_gone_ms) : 0;
    if (&g_ing_fetch_gone_ms != NULL) g_ing_fetch_gone_ms = 150;
    CHECK(park_fetch_request(0, "default", "r.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
    CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ);
    uint64_t id_late = m.u.fetch_req.request_id;
    CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", "r.test.") && k.failed);
    g_ing_fetch_timeout_ms = 30000;
    if (&g_ing_fetch_gone_ms != NULL) g_ing_fetch_gone_ms = was_gone;
    CHECK(atomic_load(&elem_of("default", "r.test.")->state) == ZDIR_ST_ABSENT);
    send_zone(f[0], &e, 0, "r.test.", 13, id_late, 11);
    CHECK(!wake_next(&k, 300));
    CHECK(zdir_entry(elem_of("default", "r.test.")) == NULL);
    CHECK(park_fetch_request(0, "default", "r.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
    CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ && m.u.fetch_req.request_id != id_late);
    send_failed(f[0], &e, 0, "r.test.", m.u.fetch_req.request_id);
    CHECK(wake_next(&k, 5000) && k.failed);

    /* -- without the zone store: a zone out of memory was asked for and the loader finds that it is a secondary now.  0: the settings come (the zone is a secondary); 1: it was deleted meanwhile, and the
     *    late settings do not bring it back */
    for (int del = 0; del < 2; del++) {
        const char *zn = del ? "lsec2.test." : "lsec1.test.", *masters = "masters { 192.0.2.1; };";
        const int64_t sid = 9701 + del;
        uint8_t dg[KDB_DIGEST_LEN];
        memset(dg, 7, sizeof(dg));
        CHECK(dbreg_commit_cold("default", zn, sid, 5, dg, NULL) == 0);
        snapshot_apply_db_delta();
        CHECK(park_fetch_request(0, "default", zn, KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
        CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, zn) == 0);
        const uint64_t id = m.u.fetch_req.request_id;
        if (del) {
            CHECK(dbreg_delete("default", zn, sid) == 1);
            snapshot_apply_db_delta();
        }
        kdb_enc_begin(&e, KDB_T_ZONE_BEGIN);
        kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, zn); kdb_enc_i64(&e, 3, sid); kdb_enc_u8(&e, 4, KDB_ZK_SECONDARY);
        kdb_enc_u32(&e, 5, 0); kdb_enc_u32(&e, 6, 0); kdb_enc_u64(&e, 7, 0); kdb_enc_bytes(&e, 8, dg, sizeof(dg));
        kdb_enc_str(&e, 9, masters); kdb_enc_u64(&e, 11, id);
        kdb_enc_end(&e);
        kdb_enc_begin(&e, KDB_T_ZONE_END);
        kdb_enc_u64(&e, 1, 0);
        kdb_enc_end(&e);
        ch_send(f[0], &e);
        const bool woken = wake_next(&k, 5000);                              /* (the request is over) */
        const zone_db_entry_t *se = dbreg_lookup_entry("default", zn);
        CHECK(woken);
        if (del ? se != NULL : !se || !se->is_secondary) printf("  %s: %s\n", zn, del ? "the late settings brought the deleted zone back" : "the settings did not make it a secondary");
        CHECK(del ? se == NULL : se && se->is_secondary);
        (void)dbreg_delete("default", zn, sid);
        snapshot_apply_db_delta();
    }

    /* -- a restarted loader: the supervisor hands over a new pair of streams; what was not answered is asked again */
    CHECK(park_fetch_request(0, "default", "r.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
    CHECK(ch_next(&fetchc, &m, 5000) && m.type == KDB_T_FETCH_REQ);
    uint64_t id_open = m.u.fetch_req.request_id;
    int a2[2], f2[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, a2) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, f2) == 0);
    hand_over(c[0], a2[1], f2[1]);
    static ch_t fetch2;
    ch_init_fetch(&fetch2, f2[0], KDB_FROM_BACKEND);
    CHECK(ch_next(&fetchc, &m, 5000) == false && fetchc.eof);                 /* the old fetch stream was closed */
    CHECK(!ch_next(&fetch2, &m, 100) && !fetch2.eof && fetch2.ncfg == 0);     /* (nothing before the HELLO: the loader has no CONFIG to read a request with) */
    send_hello(a2[0], &e);
    CHECK(ch_next(&fetch2, &m, 5000) && m.type == KDB_T_FETCH_REQ && m.u.fetch_req.request_id > id_open && strcmp(m.u.fetch_req.name, "r.test.") == 0 && fetch2.ncfg == 1);
    send_failed(f2[0], &e, 0, "r.test.", m.u.fetch_req.request_id);
    CHECK(wake_next(&k, 5000) && k.failed);

    /* -- bytes that are not KDB1: the fetch stream is closed, a request after that is answered at once */
    static const uint8_t junk[] = "NOT KDB1, JUST BYTES.";
    CHECK(write(f2[0], junk, sizeof(junk)) == (ssize_t)sizeof(junk));
    CHECK(!ch_next(&fetch2, &m, 5000) && fetch2.eof);
    CHECK(park_fetch_request(0, "default", "r.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
    CHECK(wake_next(&k, 5000) && k.failed);
    CHECK(atomic_load(&elem_of("default", "r.test.")->state) == ZDIR_ST_ABSENT);        /* (a failed request leaves the zone to be asked again) */

    /* -- a loader that has no fetch stream (an older one): the requests in flight are failed at once, the old fetch stream is gone */
    int a3[2], f3[2], a4[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, a3) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, f3) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, a4) == 0);
    hand_over(c[0], a3[1], f3[1]);
    static ch_t fetch3;
    ch_init_fetch(&fetch3, f3[0], KDB_FROM_BACKEND);
    send_hello(a3[0], &e);
    usleep(100000);
    CHECK(park_fetch_request(0, "default", "r.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
    CHECK(ch_next(&fetch3, &m, 5000) && m.type == KDB_T_FETCH_REQ);
    hand_over(c[0], a4[1], -1);
    CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", "r.test.") && k.failed);
    CHECK(!ch_next(&fetch3, &m, 5000) && fetch3.eof);
    CHECK(park_fetch_request(0, "default", "r.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
    CHECK(wake_next(&k, 5000) && k.failed);

    /* -- review 2026-11-23 D-L4: a zone begun (ZONE_BEGIN and the first piece of its image) and never finished, on the batch stream and on the fetch stream.
     *    The streams stay open while the stall time has not passed; past it (shortened from 120 s) both are closed (the partial image is freed with the job);
     *    the fetch that was out is failed when the next loader comes */
    {
        printf("[D-L4: a zone begun and never finished]\n");
        int a6[2], f6[2], a7[2];
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, a6) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, f6) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, a7) == 0);
        hand_over(c[0], a6[1], f6[1]);
        static ch_t main6, fetch6;
        ch_init(&main6, a6[0], KDB_FROM_BACKEND);
        ch_init_fetch(&fetch6, f6[0], KDB_FROM_BACKEND);
        kdb_enc_begin(&e, KDB_T_HELLO);
        kdb_enc_u16(&e, 1, KDB_VERSION); kdb_enc_str(&e, 2, "test-loader"); kdb_enc_str(&e, 3, "sqlite3"); kdb_enc_u32(&e, 4, 4243); kdb_enc_u32(&e, 5, KDB_FEAT_IMAGE | KDB_FEAT_FGP); kdb_enc_u32(&e, 6, ZONE_IMAGE_VERSION);
        kdb_enc_end(&e);
        ch_send(a6[0], &e);
        CHECK(ch_next(&main6, &m, 5000) && m.type == KDB_T_CONFIG);
        CHECK(ch_next(&main6, &m, 5000) && m.type == KDB_T_DEBUG);
        zone_image_t *img = zi_zone("stall.test.", 3, NULL, NULL, 0);
        CHECK(img && img->total_size > sizeof(zone_image_t));
        kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);
        kdb_enc_u64(&e, 1, 77); kdb_enc_u8(&e, 2, KDB_BATCH_DIFF); kdb_enc_u64(&e, 3, 0);
        kdb_enc_end(&e);
        zi_begin(&e, 0, "stall.test.", 77, 3, 3, 0, 0, NULL, NULL, img->n_rrs, img->total_size);
        zi_chunks(&e, img, sizeof(zone_image_t), 0);                              /* (the header only: the rest never comes) */
        ch_send(a6[0], &e);
        CHECK(park_fetch_request(0, "default", "r.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
        CHECK(ch_next(&fetch6, &m, 5000) && m.type == KDB_T_FETCH_REQ);
        CHECK_MSG(m.u.fetch_req.has_fgp && m.u.fetch_req.fg_pressure == 1, "a loader with KDB_FEAT_FGP: tag 9 %d, %u (want 1: the query's own fetch is in flight, nothing waits)", (int)m.u.fetch_req.has_fgp, m.u.fetch_req.fg_pressure);   /* (0.7 plan A) */
        zone_image_t *rimg = zi_zone("r.test.", 14, NULL, NULL, 0);
        CHECK(rimg && rimg->total_size > sizeof(zone_image_t));
        zi_begin(&e, 0, "r.test.", 11, 14, 14, 0, m.u.fetch_req.request_id, NULL, NULL, rimg->n_rrs, rimg->total_size);
        zi_chunks(&e, rimg, sizeof(zone_image_t), 0);
        ch_send(f6[0], &e);
        zone_image_free(img);
        zone_image_free(rimg);
        /* within the stall time nothing happens (the default, 120 s) */
        CHECK_MSG(!ch_next(&main6, &m, 700) && !main6.eof, "the batch stream: a message or the end before the stall time (eof %d)", (int)main6.eof);
        CHECK_MSG(!ch_next(&fetch6, &m, 10) && !fetch6.eof, "the fetch stream: a message or the end before the stall time (eof %d)", (int)fetch6.eof);
        atomic_store(&g_ing_zone_stall_ms, 300);
        CHECK_MSG(!ch_next(&main6, &m, 10000) && main6.eof, "the batch stream was not closed after the stall time (eof %d)", (int)main6.eof);
        CHECK_MSG(!ch_next(&fetch6, &m, 10000) && fetch6.eof, "the fetch stream was not closed after the stall time (eof %d)", (int)fetch6.eof);
        atomic_store(&g_ing_zone_stall_ms, 120000);
        CHECK(dbreg_lookup_entry("default", "stall.test.") == NULL);              /* (nothing of the zone was installed) */
        hand_over(c[0], a7[1], -1);                                                 /* a loader without a fetch stream: the fetch that was out is failed */
        CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", "r.test.") && k.failed);
        close(a6[0]);
        close(f6[0]);
    }

    /* ======================================================================================================================================
     * 0.7 P-B: the wait queue.  A worker marks the zone as claimed and asks (fetch_gate(), PARK_PRIO_CLAIMED on the request); it is never refused.  The ingest thread takes a
     * place of fetch-concurrency and a token of fetch-rate when it makes the request; a request that cannot be made now (every place taken, the bucket empty, the database
     * zones above the hard line and no room yet) waits in its queue, oldest first, holding the claim mark only, and is dropped at its deadline (park-timeout).  The loader's
     * end of a new pair of streams is made here (the one of the tests above has no fetch stream), the cold zones are zones of the batch of the cache tests taken out of memory
     * with dbreg_test_evict().
     * ====================================================================================================================================== */
    {
        printf("[0.7 P-B: places, tokens and the wait queue]\n");
        enum { NC = 320 };
        static char cz[NC][24];
        int a5[2], f5[2];
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, a5) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, f5) == 0);
        hand_over(c[0], a5[1], f5[1]);
        static ch_t fetch5;
        ch_init_fetch(&fetch5, f5[0], KDB_FROM_BACKEND);
        send_hello(a5[0], &e);
        usleep(100000);
        for (int w = 1; w < GS_W; w++) park_register_worker(w, -1);
        int nc = 0;
        for (int i = 300; i < 2500 && nc < NC; i++) {
            snprintf(cz[nc], sizeof(cz[nc]), "z%04d.test.", i);
            if (dbreg_lookup_entry("default", cz[nc]) != NULL && !dbreg_test_evict("default", cz[nc])) continue;       /* (in memory and cannot be taken out: not cold) */
            if (elem_of("default", cz[nc]) == NULL) continue;
            nc++;
        }
        CHECK(nc == NC);
        for (int i = 0; i < 200 && dbreg_evict_inflight() != 0; i++) usleep(50000);
        drain_wakes();
        gate_cfg("fetch-concurrency 256; memory-limit 1024g;", 256, 0, 0);
        CHECK(park_places_used() == 0 && st_field("fetchq", "in_flight") == 0 && st_field("fetchq", "queued") == 0);
        park_key_t k1;
        kdb_msg_t m2;
        #define COLD_EL(i) elem_of("default", cz[i])
        #define IS_COLD(i) (COLD_EL(i) != NULL && zdir_entry(COLD_EL(i)) == NULL && atomic_load(&COLD_EL(i)->state) == ZDIR_ST_ABSENT)
        #define ST(line, name) st_field(line, name)
        CHECK(IS_COLD(0) && IS_COLD(1) && IS_COLD(2));

        /* a fetch that ends well: the request reaches the loader with the plain priority, the place is held from then until the zone is installed (and before the workers are
         * woken), the claim mark is gone as soon as the fetch has begun (the zone is LOADING) */
        CHECK(worker_ask(0, COLD_EL(0), "default", cz[0], KDB_FETCH_FULL) == 1);
        CHECK(req_next(&fetch5, &m, 5000) && strcmp(m.u.fetch_req.name, cz[0]) == 0 && m.u.fetch_req.priority == KDB_FETCH_PRIO_QUERY && m.u.fetch_req.mode == KDB_FETCH_FULL);
        CHECK(park_places_used() == 1 && ST("fetchq", "in_flight") == 1 && NOT_CLAIMED(park_claim_key("default", cz[0])));
        int zi = 0;
        CHECK(sscanf(cz[0], "z%d", &zi) == 1);
        send_zone(f5[0], &e, 0, cz[0], 1, m.u.fetch_req.request_id, 1000 + zi);
        CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", cz[0]) && !k.failed);
        CHECK(park_places_used() == 0 && zdir_entry(COLD_EL(0)) != NULL);
        /* a zone that is in memory by the time the ingest thread looks at a request that holds a claim: the workers are woken (not failed), nothing is asked, the mark goes */
        CHECK(fetch_gate("default", COLD_EL(0)) == FETCH_GATE_ASK);          /* (not ABSENT any more: no claim) */
        CHECK(park_claim_mark(park_claim_key("default", cz[0])) && park_fetch_request(0, "default", cz[0], KDB_FETCH_PRIO_QUERY | PARK_PRIO_CLAIMED, KDB_FETCH_FULL));
        CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", cz[0]) && !k.failed);
        CHECK(wait_places(0, 2000) && !ch_next(&fetch5, &m2, 200) && NOT_CLAIMED(park_claim_key("default", cz[0])) && ST("fetchq", "queued") == 0);
        (void)dbreg_test_evict("default", cz[0]);                                  /* (cold again) */

        /* a fetch that fails: the place is back, the workers are told */
        CHECK(worker_ask(0, COLD_EL(1), "default", cz[1], KDB_FETCH_FULL) == 1);
        CHECK(req_next(&fetch5, &m, 5000) && strcmp(m.u.fetch_req.name, cz[1]) == 0 && park_places_used() == 1);
        send_failed(f5[0], &e, 0, cz[1], m.u.fetch_req.request_id);
        CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", cz[1]) && k.failed);
        CHECK(wait_places(0, 2000));

        /* a second fetch of a zone that was taken out again: the same */
        CHECK(worker_ask(0, COLD_EL(2), "default", cz[2], KDB_FETCH_FULL) == 1);
        CHECK(req_next(&fetch5, &m, 5000) && strcmp(m.u.fetch_req.name, cz[2]) == 0);
        CHECK(sscanf(cz[2], "z%d", &zi) == 1);
        send_zone(f5[0], &e, 0, cz[2], 1, m.u.fetch_req.request_id, 1000 + zi);
        CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", cz[2]) && !k.failed);
        CHECK(wait_places(0, 2000));
        (void)dbreg_test_evict("default", cz[2]);

        /* two requests with a claim for the same zone reached the ingest thread (two workers raced at the gate): the second is a duplicate, one FETCH_REQ is sent, one place is
         * held until it is over */
        CHECK(IS_COLD(3));
        drain_wakes();
        for (int w = 0; w < 2; w++) CHECK(park_fetch_request(w, "default", cz[3], KDB_FETCH_PRIO_QUERY | PARK_PRIO_CLAIMED, KDB_FETCH_FULL));
        CHECK(req_next(&fetch5, &m, 5000) && strcmp(m.u.fetch_req.name, cz[3]) == 0);
        CHECK(wait_places(1, 2000));
        CHECK(!ch_next(&fetch5, &m2, 300));                                         /* (no second FETCH_REQ) */
        send_failed(f5[0], &e, 0, cz[3], m.u.fetch_req.request_id);
        CHECK(wake_next(&k, 5000) && k.failed && wake_ring_next(1, &k1, 2000) && k1.failed);     /* (the fetch is over: every worker is told) */
        CHECK(wait_places(0, 2000));

        /* a view that takes no database zones, a zone of the registry that does not exist: answered at once as failed, the marks go */
        CHECK(park_claim_mark(park_claim_key("nosuchview", "z.test.")) && park_fetch_request(0, "nosuchview", "z.test.", KDB_FETCH_PRIO_QUERY | PARK_PRIO_CLAIMED, KDB_FETCH_FULL));
        CHECK(wake_next(&k, 5000) && park_key_is(&k, "nosuchview", "z.test."));          /* (the wake) */
        CHECK(k.failed);
        CHECK(wait_places(0, 2000));
        CHECK(NOT_CLAIMED(park_claim_key("nosuchview", "z.test.")));
        CHECK(park_claim_mark(park_claim_key("default", "ghost.test.")) && park_fetch_request(0, "default", "ghost.test.", KDB_FETCH_PRIO_QUERY | PARK_PRIO_CLAIMED, KDB_FETCH_FULL));
        CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", "ghost.test."));          /* (the wake) */
        CHECK(k.failed);
        CHECK(wait_places(0, 2000));
        CHECK(NOT_CLAIMED(park_claim_key("default", "ghost.test.")));
        CHECK(!ch_next(&fetch5, &m2, 200));

        /* ---- P-A: no rate limit (the default): 40 requests at once all go out, nothing waits, the bucket is not used */
        {
            printf("[0.7 P-A: fetch-rate unlimited]\n");
            drain_wakes();
            unsigned long long r0 = ST("fetch", "refused_by_rate"), w0 = ST("fetchq", "waited");
            static kdb_msg_t out[40];
            for (int i = 0; i < 40; i++) CHECK(IS_COLD(100 + i) && worker_ask(i % 4, COLD_EL(100 + i), "default", cz[100 + i], KDB_FETCH_FULL) == 1);
            for (int i = 0; i < 40; i++) CHECK(req_next(&fetch5, &out[i], 5000));
            CHECK(ST("fetch", "refused_by_rate") == r0 && ST("fetchq", "waited") == w0 && ST("fetchq", "queued") == 0 && park_places_used() == 40);
            CHECK(park_rate_level(mono_ms()) == 0);                                  /* (no bucket) */
            for (int i = 0; i < 40; i++) send_failed(f5[0], &e, 0, out[i].u.fetch_req.name, out[i].u.fetch_req.request_id);
            CHECK(wait_places(0, 5000));
            drain_wakes_settled();
        }

        /* ---- no refusal when the pool is full: fetch-concurrency 2.  Two fetches in flight; the requests that come after wait, in order, and go out one for each place that
         * is freed; none is refused (`shed` and the wakes say so) */
        {
            printf("[0.7 P-B: the pool is full, the requests wait in order]\n");
            gate_cfg("fetch-concurrency 2; park-timeout 5000; memory-limit 1024g;", 2, 0, 0);
            drain_wakes();
            CHECK(IS_COLD(8) && IS_COLD(9) && IS_COLD(10) && IS_COLD(11) && IS_COLD(12) && IS_COLD(13));
            unsigned long long s0 = ST("cache", "shed"), w0 = ST("fetchq", "waited"), dd0 = ST("fetchq", "queue_dropped");
            kdb_msg_t fl[6];
            CHECK(worker_ask(0, COLD_EL(8), "default", cz[8], KDB_FETCH_FULL) == 1 && worker_ask(0, COLD_EL(9), "default", cz[9], KDB_FETCH_FULL) == 1);
            CHECK(req_next(&fetch5, &fl[0], 5000) && req_next(&fetch5, &fl[1], 5000) && park_places_used() == 2);
            /* three more: none refused, none wakes anybody, none reaches the loader; they hold a mark each and no place */
            for (int i = 10; i < 13; i++) CHECK(worker_ask(1, COLD_EL(i), "default", cz[i], KDB_FETCH_FULL) == 1);
            for (int i = 0; i < 400 && ST("fetchq", "queued") != 3; i++) usleep(5000);
            CHECK(ST("fetchq", "queued") == 3 && ST("fetchq", "waited") == w0 + 3 && ST("fetchq", "queue_peak") >= 3 && park_places_used() == 2);
            CHECK(!ch_next(&fetch5, &m2, 200) && !park_wake_pending(park_wake_ring(0)) && !park_wake_pending(park_wake_ring(1)) && ST("cache", "shed") == s0);
            for (int i = 10; i < 13; i++) CHECK(park_claim_held(park_claim_key("default", cz[i])));
            /* a worker that asks for a zone that waits parks without a claim, and its request is dropped (one entry per zone); the zone is not asked for twice */
            CHECK(fetch_gate("default", COLD_EL(10)) == FETCH_GATE_ASK);
            CHECK(park_fetch_request(2, "default", cz[10], KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
            usleep(100000);
            CHECK(ST("fetchq", "queued") == 3 && ST("fetchq", "waited") == w0 + 3 && !park_wake_pending(park_wake_ring(2)));
            /* a request that comes now goes behind the ones that wait */
            CHECK(worker_ask(3, COLD_EL(13), "default", cz[13], KDB_FETCH_FULL) == 1);
            for (int i = 0; i < 400 && ST("fetchq", "queued") != 4; i++) usleep(5000);
            CHECK(ST("fetchq", "queued") == 4 && park_places_used() == 2);
            /* a place is freed: the oldest goes, and only it; the others follow in their order, one for each place */
            for (int i = 0; i < 4; i++) {
                send_failed(f5[0], &e, 0, fl[i].u.fetch_req.name, fl[i].u.fetch_req.request_id);
                CHECK(req_next(&fetch5, &fl[i + 2], 5000) && strcmp(fl[i + 2].u.fetch_req.name, cz[10 + i]) == 0);
                CHECK(!ch_next(&fetch5, &m2, 100) && ST("fetchq", "queued") == (unsigned)(3 - i) && park_places_used() == 2 && NOT_CLAIMED(park_claim_key("default", cz[10 + i])));
                drain_wakes();
            }
            CHECK(ST("cache", "shed") == s0 && ST("fetchq", "queue_dropped") == dd0);          /* (nothing was refused or dropped all the time) */
            send_failed(f5[0], &e, 0, fl[4].u.fetch_req.name, fl[4].u.fetch_req.request_id);
            send_failed(f5[0], &e, 0, fl[5].u.fetch_req.name, fl[5].u.fetch_req.request_id);
            CHECK(wait_places(0, 5000));
            drain_wakes_settled();
        }

        /* ---- the deadline: park-timeout 400.  A request that waits for a place is dropped when it is over: the mark goes, the workers are woken (not failed), the place of
         * the fetches in flight is untouched, nothing was refused; a query that comes afterwards asks again and is queued anew */
        {
            printf("[0.7 P-B: a request past its deadline is dropped and releases everything]\n");
            gate_cfg("fetch-concurrency 2; park-timeout 400; memory-limit 1024g;", 2, 0, 0);
            drain_wakes();
            CHECK(IS_COLD(14) && IS_COLD(15) && IS_COLD(16) && IS_COLD(17));
            kdb_msg_t fl[2], rq;
            CHECK(worker_ask(0, COLD_EL(14), "default", cz[14], KDB_FETCH_FULL) == 1 && worker_ask(0, COLD_EL(15), "default", cz[15], KDB_FETCH_FULL) == 1);
            CHECK(req_next(&fetch5, &fl[0], 5000) && req_next(&fetch5, &fl[1], 5000) && park_places_used() == 2);
            unsigned long long s0 = ST("cache", "shed"), d0 = ST("fetchq", "queue_dropped"), to0 = ST("cache", "room_timeouts"), rw0 = ST("cache", "room_waits");
            int64_t t0 = mono_ms();
            CHECK(worker_ask(0, COLD_EL(16), "default", cz[16], KDB_FETCH_FULL) == 1 && worker_ask(1, COLD_EL(17), "default", cz[17], KDB_FETCH_FULL) == 1);
            for (int i = 0; i < 5000 && ST("fetchq", "queued") != 2; i++) usleep(2000);
            CHECK(ST("fetchq", "queued") == 2 && park_claim_held(park_claim_key("default", cz[16])) && park_claim_held(park_claim_key("default", cz[17])));
            for (int i = 0; i < 400 && ST("fetchq", "queued") != 0; i++) usleep(10000);
            int64_t dt = mono_ms() - t0;
            printf("  (deadline: queued=%llu dt=%lld dropped=%llu d0=%llu)\n", ST("fetchq", "queued"), (long long)dt, ST("fetchq", "queue_dropped"), d0);
            CHECK(ST("fetchq", "queued") == 0 && dt >= 380 && dt < 3000);
            CHECK(ST("fetchq", "queue_dropped") == d0 + 2 && NOT_CLAIMED(park_claim_key("default", cz[16])) && NOT_CLAIMED(park_claim_key("default", cz[17])));
            CHECK(park_places_used() == 2 && ST("cache", "shed") == s0 && ST("cache", "room_timeouts") == to0 && ST("cache", "room_waits") == rw0);   /* (not held up by room) */
            CHECK(!ch_next(&fetch5, &m2, 100));                                      /* (nothing was fetched for them) */
            for (int w = 0; w < GS_W; w++) {                                         /* the workers that asked are woken (not failed): a query with time left asks again; the others are not troubled (the claim knows who asked: worker 0 for cz[16], worker 1 for cz[17]) */
                int seen = 0;
                while (wake_ring_next(w, &k1, 300)) {
                    CHECK(!k1.failed && (park_key_is(&k1, "default", cz[w == 0 ? 16 : 17])));
                    seen++;
                }
                CHECK(seen == (w == 0 || w == 1 ? 1 : 0));
            }
            /* ... and does: a new entry; a place is freed, and the request goes out */
            CHECK(worker_ask(2, COLD_EL(16), "default", cz[16], KDB_FETCH_FULL) == 1);
            for (int i = 0; i < 5000 && ST("fetchq", "queued") != 1; i++) usleep(2000);
            CHECK(ST("fetchq", "queued") == 1);
            send_failed(f5[0], &e, 0, fl[0].u.fetch_req.name, fl[0].u.fetch_req.request_id);
            CHECK(req_next(&fetch5, &rq, 5000) && strcmp(rq.u.fetch_req.name, cz[16]) == 0 && ST("fetchq", "queued") == 0);
            send_failed(f5[0], &e, 0, fl[1].u.fetch_req.name, fl[1].u.fetch_req.request_id);
            send_failed(f5[0], &e, 0, rq.u.fetch_req.name, rq.u.fetch_req.request_id);
            CHECK(wait_places(0, 5000));
            drain_wakes_settled();
        }

        /* ---- a transfer's request (no worker's) waits like a query's, once per zone; a background request does not wait (and is not refused for the queue: it is dropped when no
         * place is free, counted in `shed`) */
        {
            printf("[0.7 P-B: a transfer waits, a background request does not]\n");
            gate_cfg("fetch-concurrency 2; park-timeout 5000; memory-limit 1024g;", 2, 0, 0);
            drain_wakes();
            CHECK(IS_COLD(18) && IS_COLD(19) && IS_COLD(20) && IS_COLD(21));
            kdb_msg_t fl[3];
            CHECK(worker_ask(0, COLD_EL(18), "default", cz[18], KDB_FETCH_FULL) == 1 && worker_ask(0, COLD_EL(19), "default", cz[19], KDB_FETCH_FULL) == 1);
            CHECK(req_next(&fetch5, &fl[0], 5000) && req_next(&fetch5, &fl[1], 5000) && park_places_used() == 2);
            unsigned long long s0 = ST("cache", "shed");
            CHECK(park_fetch_request_any("default", cz[20], KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
            for (int i = 0; i < 5000 && ST("fetchq", "queued") != 1; i++) usleep(2000);
            CHECK(ST("fetchq", "queued") == 1 && ST("cache", "shed") == s0 && park_claim_held(park_claim_key("default", cz[20])));
            CHECK(park_fetch_request_any("default", cz[20], KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));         /* (the transfer asks again: the same entry) */
            usleep(100000);
            CHECK(ST("fetchq", "queued") == 1);
            CHECK(park_fetch_request_any("default", cz[21], KDB_FETCH_PRIO_BACKGROUND, KDB_FETCH_FULL));    /* (a background request: not queued, dropped) */
            for (int i = 0; i < 200 && ST("cache", "shed") == s0; i++) usleep(10000);
            CHECK(ST("cache", "shed") == s0 + 1 && ST("fetchq", "queued") == 1 && NOT_CLAIMED(park_claim_key("default", cz[21])));
            CHECK(!ch_next(&fetch5, &m2, 100));
            send_failed(f5[0], &e, 0, fl[0].u.fetch_req.name, fl[0].u.fetch_req.request_id);
            CHECK(req_next(&fetch5, &fl[2], 5000) && strcmp(fl[2].u.fetch_req.name, cz[20]) == 0 && fl[2].u.fetch_req.priority == KDB_FETCH_PRIO_QUERY);
            CHECK(ST("fetchq", "queued") == 0 && NOT_CLAIMED(park_claim_key("default", cz[20])));
            send_failed(f5[0], &e, 0, fl[1].u.fetch_req.name, fl[1].u.fetch_req.request_id);
            send_failed(f5[0], &e, 0, fl[2].u.fetch_req.name, fl[2].u.fetch_req.request_id);
            CHECK(wait_places(0, 5000));
            drain_wakes_settled();
        }

        /* ---- 0.7: the wait queue is full (true overload): the request is shed, counted (`queue_full`), and its queries are dropped (the key says PARK_ASK_DROP: the worker answers nothing), not answered "not ready" ---- */
        {
            printf("[0.7: a full wait queue sheds the request, the queries are dropped]\n");
            gate_cfg("fetch-concurrency 2; park-timeout 30000; memory-limit 1024g;", 2, 0, 0);
            drain_wakes();
            CHECK(IS_COLD(22) && IS_COLD(23) && IS_COLD(24) && IS_COLD(25));
            atomic_store(&db_ingest_test_wq_max, 1);
            kdb_msg_t fl[3];
            CHECK(worker_ask(0, COLD_EL(22), "default", cz[22], KDB_FETCH_FULL) == 1 && worker_ask(0, COLD_EL(23), "default", cz[23], KDB_FETCH_FULL) == 1);
            CHECK(req_next(&fetch5, &fl[0], 5000) && req_next(&fetch5, &fl[1], 5000) && park_places_used() == 2);
            CHECK(worker_ask(0, COLD_EL(24), "default", cz[24], KDB_FETCH_FULL) == 1);                  /* (no place: it waits, the queue holds one) */
            for (int i = 0; i < 5000 && ST("fetchq", "queued") != 1; i++) usleep(2000);
            CHECK(ST("fetchq", "queued") == 1);
            const unsigned long long qf0 = ST("fetchq", "queue_full"), sh0 = ST("cache", "shed");
            CHECK(worker_ask(0, COLD_EL(25), "default", cz[25], KDB_FETCH_FULL) == 1);                  /* (the queue is full: shed) */
            park_key_t dk;
            CHECK(wake_ring_next(0, &dk, 5000) && dk.ask == PARK_ASK_DROP && !dk.failed && park_key_is(&dk, "default", cz[25]));
            CHECK(ST("fetchq", "queue_full") == qf0 + 1 && ST("cache", "shed") == sh0 + 1 && ST("fetchq", "queued") == 1 && NOT_CLAIMED(park_claim_key("default", cz[25])));
            CHECK(!ch_next(&fetch5, &m2, 100));
            send_failed(f5[0], &e, 0, fl[0].u.fetch_req.name, fl[0].u.fetch_req.request_id);
            CHECK(req_next(&fetch5, &fl[2], 5000) && strcmp(fl[2].u.fetch_req.name, cz[24]) == 0);       /* (the one that waited goes when a place is free) */
            send_failed(f5[0], &e, 0, fl[1].u.fetch_req.name, fl[1].u.fetch_req.request_id);
            send_failed(f5[0], &e, 0, fl[2].u.fetch_req.name, fl[2].u.fetch_req.request_id);
            CHECK(wait_places(0, 5000));
            atomic_store(&db_ingest_test_wq_max, 0);
            drain_wakes();
        }

        /* ---- (0.7 store) the wait queue is there without memory-limit too: a zone that the store knows without an image, or one of a database without a store, is fetched for a query
         * with no limit set, and the requests over fetch-concurrency wait for a place, as with a limit (before: with no limit nothing held them back, and what did not find a slot of the
         * table of 256 was refused, after two sections of the registry's lock) */
        {
            printf("[0.7 P-B: no memory-limit: the requests over fetch-concurrency wait]\n");
            gate_cfg("fetch-concurrency 2; park-timeout 5000;", 2, 0, 0);
            drain_wakes();
            CHECK(IS_COLD(18) && IS_COLD(19) && IS_COLD(20));
            kdb_msg_t fl[3];
            CHECK(worker_ask(0, COLD_EL(18), "default", cz[18], KDB_FETCH_FULL) == 0 && worker_ask(0, COLD_EL(19), "default", cz[19], KDB_FETCH_FULL) == 0);       /* (no limit: no gate, no claim) */
            CHECK(req_next(&fetch5, &fl[0], 5000) && req_next(&fetch5, &fl[1], 5000) && park_places_used() == 2);
            unsigned long long s0 = ST("cache", "shed"), tf0 = ST("fetchq", "table_full");
            CHECK(worker_ask(0, COLD_EL(20), "default", cz[20], KDB_FETCH_FULL) == 0);
            for (int i = 0; i < 5000 && ST("fetchq", "queued") != 1; i++) usleep(2000);
            CHECK(ST("fetchq", "queued") == 1 && ST("cache", "shed") == s0 && ST("fetchq", "table_full") == tf0 && !ch_next(&fetch5, &m2, 100));
            send_failed(f5[0], &e, 0, fl[0].u.fetch_req.name, fl[0].u.fetch_req.request_id);
            CHECK(req_next(&fetch5, &fl[2], 5000) && strcmp(fl[2].u.fetch_req.name, cz[20]) == 0 && ST("fetchq", "queued") == 0);
            send_failed(f5[0], &e, 0, fl[1].u.fetch_req.name, fl[1].u.fetch_req.request_id);
            send_failed(f5[0], &e, 0, fl[2].u.fetch_req.name, fl[2].u.fetch_req.request_id);
            CHECK(wait_places(0, 5000));
            drain_wakes_settled();
        }

        /* ---- a configured rate waits (it does not refuse): fetch-rate 4, a bucket of 4.  Eight requests: four go out at once, the rest wait for the bucket and go out in order
         * as it fills (a token every 250 ms); nothing is refused, nobody is failed.  A reload to no rate sends the ones that wait at once. */
        {
            printf("[0.7 P-B: fetch-rate 4: the requests over it wait]\n");
            gate_cfg("fetch-concurrency 256; fetch-rate 4; park-timeout 5000; memory-limit 1024g;", 256, 4, 0);
            drain_wakes();
            int64_t t0 = mono_ms();                                                    /* (before the reset: the bucket is full from here, no token comes earlier than t0 + 250) */
            park_rate_reset();
            unsigned long long r0 = ST("fetch", "refused_by_rate"), s0 = ST("cache", "shed");
            static kdb_msg_t got[8];
            for (int i = 0; i < 8; i++) CHECK(IS_COLD(30 + i) && worker_ask(0, COLD_EL(30 + i), "default", cz[30 + i], KDB_FETCH_FULL) == 1);
            for (int i = 0; i < 4; i++) CHECK(req_next(&fetch5, &got[i], 2000) && strcmp(got[i].u.fetch_req.name, cz[30 + i]) == 0);
            CHECK(mono_ms() - t0 < 600);
            /* The ones over the rate wait in the queue; every request is either started (it holds a place) or queued, and the bucket starts one more every 250 ms since t0, so on a slow run (ASan, a loaded
             * host: the first four and the checks take long) a token may have come since the four were read: 4 + k started, 4 - k queued, k <= the time passed / 250 ms.  Read both until they add up to
             * 8 (a token moves a request between them in two steps), then check them against the time of the read: no more started than the bucket gave, and while fewer than three tokens
             * could have come some are still waiting. */
            unsigned long long wq = 0, wp = 0;
            int64_t tq = 0;
            for (int i = 0; i < 100; i++) {
                wq = ST("fetchq", "queued");
                wp = park_places_used();
                tq = mono_ms() - t0;
                if (wq + wp == 8) break;
                usleep(2000);
            }
            CHECK(wq + wp == 8 && wp >= 4 && wp <= 4 + (unsigned long long)((tq + 50) / 250));
            CHECK(wq >= 1 || tq >= 700);
            CHECK(!park_wake_pending(park_wake_ring(0)) && ST("fetch", "refused_by_rate") == r0 && ST("cache", "shed") == s0);
            for (int i = 4; i < 8; i++) CHECK(req_next(&fetch5, &got[i], 4000) && strcmp(got[i].u.fetch_req.name, cz[30 + i]) == 0);
            int64_t dt = mono_ms() - t0;
            CHECK(dt >= 700 && dt < 4000);                                            /* (four more tokens at four a second) */
            CHECK(ST("fetchq", "queued") == 0 && ST("fetch", "refused_by_rate") == r0 && ST("cache", "shed") == s0 && !park_wake_pending(park_wake_ring(0)));
            for (int i = 0; i < 8; i++) send_failed(f5[0], &e, 0, got[i].u.fetch_req.name, got[i].u.fetch_req.request_id);
            CHECK(wait_places(0, 5000));
            drain_wakes_settled();
            /* one token a second: the first goes out, two wait; the reload to no rate (the default) lets them out at once */
            gate_cfg("fetch-concurrency 256; fetch-rate 1; park-timeout 5000; memory-limit 1024g;", 256, 1, 0);
            const int64_t t1r = mono_ms();                                           /* (before the reset: the next token comes at t1r + 1000 at the earliest) */
            park_rate_reset();
            for (int i = 0; i < 3; i++) CHECK(IS_COLD(38 + i) && worker_ask(0, COLD_EL(38 + i), "default", cz[38 + i], KDB_FETCH_FULL) == 1);
            CHECK(req_next(&fetch5, &got[0], 2000) && strcmp(got[0].u.fetch_req.name, cz[38]) == 0);
            /* as above: started + queued = 3 at every instant, and a token (one a second) that came while the checks were slow moves one from the queue to a place and sends it out */
            for (int i = 0; i < 100; i++) {
                wq = ST("fetchq", "queued");
                wp = park_places_used();
                tq = mono_ms() - t1r;
                if (wq + wp == 3) break;
                usleep(2000);
            }
            CHECK(wq + wp == 3 && wp >= 1 && wp <= 1 + (unsigned long long)((tq + 50) / 1000));
            CHECK(wq >= 1 || tq >= 1900);
            /* nothing goes out before the next token: checked only while no token can come within the 150 ms of the wait (on a slow run one that did is read first by the reads after the reload,
             * the requests go out in order) */
            if (mono_ms() - t1r + 150 + 50 < 1000) CHECK(!ch_next(&fetch5, &m2, 150));
            else printf("  (slow run: fetch-rate 1 quiet window skipped, %lld ms elapsed)\n", (long long)(mono_ms() - t1r));
            int64_t t1 = mono_ms();
            gate_cfg("fetch-concurrency 256; park-timeout 5000; memory-limit 1024g;", 256, 0, 0);
            CHECK(req_next(&fetch5, &got[1], 2000) && req_next(&fetch5, &got[2], 2000) && strcmp(got[1].u.fetch_req.name, cz[39]) == 0 && strcmp(got[2].u.fetch_req.name, cz[40]) == 0);
            CHECK(mono_ms() - t1 < 900 && ST("fetchq", "queued") == 0 && ST("fetch", "refused_by_rate") == r0);
            for (int i = 0; i < 3; i++) send_failed(f5[0], &e, 0, got[i].u.fetch_req.name, got[i].u.fetch_req.request_id);
            CHECK(wait_places(0, 5000));
            drain_wakes_settled();
        }

        /* ---- 0.8: the reads behind the answers for refused zones (park_refused_fetch()) take two places of fetch-concurrency at the most, one of two (the least there is): a query
         * for another zone finds a place */
        {
            printf("[0.8: the reads of refused zones leave the places to the queries]\n");
            static const struct { unsigned conc, reads; } rc[] = { { 4, 2 }, { 2, 1 } };
            for (size_t c = 0; c < sizeof(rc) / sizeof(rc[0]); c++) {
                char conf[96];
                snprintf(conf, sizeof(conf), "fetch-concurrency %u; park-timeout 5000; memory-limit 1024g;", rc[c].conc);
                gate_cfg(conf, rc[c].conc, 0, 0);
                drain_wakes();
                static kdb_msg_t rr[8];
                unsigned n = 0;
                const int b = 100 + (int)c * 10;
                for (int i = 0; i < 8; i++) { CHECK(IS_COLD(b + i)); park_refused_fetch("default", cz[b + i]); }
                while (n < 8 && req_next(&fetch5, &rr[n], 400)) n++;
                CHECK_MSG(n == rc[c].reads && park_places_used() == rc[c].reads, "fetch-concurrency %u: %u reads of refused zones at a time, %u places", rc[c].conc, n, (unsigned)park_places_used());
                {                                            /* a query for a good zone goes out at once; while it holds the last place but one no other read of a refused zone begins */
                    const int64_t t0 = mono_ms();
                    CHECK(worker_ask(0, COLD_EL(b + 8), "default", cz[b + 8], KDB_FETCH_FULL) == 1);
                    CHECK(req_next(&fetch5, &m, 2000) && strcmp(m.u.fetch_req.name, cz[b + 8]) == 0 && mono_ms() - t0 < 1500);
                    if (rc[c].conc == 2) {
                        send_failed_id(f5[0], &e, 0, rr[0].u.fetch_req.name, rr[0].u.fetch_req.request_id, 0, "refused");
                        CHECK(wait_places(1, 3000));
                        park_refused_fetch("default", cz[b + 9]);
                        CHECK(!ch_next(&fetch5, &m2, 300) && park_places_used() == 1);
                        n = 0;
                    }
                    send_failed(f5[0], &e, 0, cz[b + 8], m.u.fetch_req.request_id);
                }
                /* one that was passed over is read when it is asked for again a second later */
                for (unsigned i = 0; i < n; i++) send_failed_id(f5[0], &e, 0, rr[i].u.fetch_req.name, rr[i].u.fetch_req.request_id, 0, "refused");
                CHECK(wait_places(0, 5000));
                drain_wakes_settled();
                usleep(1100000);
                for (int i = 0; i < 8; i++) park_refused_fetch("default", cz[b + i]);
                CHECK(req_next(&fetch5, &m, 2000));
                bool before = false;
                for (unsigned i = 0; i < rc[c].reads; i++) before |= strcmp(rr[i].u.fetch_req.name, m.u.fetch_req.name) == 0;
                CHECK(!before);
                send_failed(f5[0], &e, 0, m.u.fetch_req.name, m.u.fetch_req.request_id);
                while (req_next(&fetch5, &m, 300)) send_failed(f5[0], &e, 0, m.u.fetch_req.name, m.u.fetch_req.request_id);
                CHECK(wait_places(0, 5000));
                drain_wakes_settled();
            }
        }

        /* ---- the queue is bounded (ING_WQ_MAX = 8192 in dns_db_ingest.c): with the places taken, 8292 requests for as many zones: 8192 wait, 100 are refused (the only refusal that
         * is left: `shed` and `queue_full`, the workers are told), and when park-timeout (2 s) is over all that waited are dropped with their marks, nothing is left */
        {
            printf("[0.7 P-B: a full queue refuses, a dropped queue leaves nothing behind]\n");
            gate_cfg("fetch-concurrency 2; park-timeout 2000; memory-limit 1024g;", 2, 0, 0);
            drain_wakes();
            CHECK(IS_COLD(41) && IS_COLD(42));
            kdb_msg_t fl[2];
            CHECK(worker_ask(0, COLD_EL(41), "default", cz[41], KDB_FETCH_FULL) == 1 && worker_ask(0, COLD_EL(42), "default", cz[42], KDB_FETCH_FULL) == 1);
            CHECK(req_next(&fetch5, &fl[0], 5000) && req_next(&fetch5, &fl[1], 5000) && park_places_used() == 2);
            enum { QMAX = 8192, QEXTRA = 100 };
            unsigned long long s0 = ST("cache", "shed"), f0 = ST("fetchq", "queue_full"), d0 = ST("fetchq", "queue_dropped"), w0 = ST("fetchq", "waited");
            static char qn[QMAX + QEXTRA][24];
            for (int i = 0; i < QMAX + QEXTRA; i++) {
                snprintf(qn[i], sizeof(qn[0]), "qf%05d.test.", i);
                CHECK(park_claim_mark(park_claim_key("default", qn[i])));
                int w = i % 4;
                while (!park_fetch_request(w, "default", qn[i], KDB_FETCH_PRIO_QUERY | PARK_PRIO_CLAIMED, KDB_FETCH_FULL)) {
                    usleep(200);
                    park_key_t kk;
                    while (park_wake_pop(park_wake_ring(w), &kk)) {}
                }
                if (i % 64 == 0) {
                    park_key_t kk;
                    for (int ww = 0; ww < GS_W; ww++) while (park_wake_pop(park_wake_ring(ww), &kk)) {}
                }
            }
            for (int i = 0; i < 1000 && ST("fetchq", "queue_full") != f0 + QEXTRA; i++) {
                park_key_t kk;
                for (int ww = 0; ww < GS_W; ww++) while (park_wake_pop(park_wake_ring(ww), &kk)) {}
                usleep(5000);
            }
            CHECK(ST("fetchq", "queue_full") == f0 + QEXTRA && ST("cache", "shed") == s0 + QEXTRA && ST("fetchq", "waited") == w0 + QMAX);
            CHECK(ST("fetchq", "queue_peak") >= QMAX && park_places_used() == 2);
            int held = 0;
            for (int i = 0; i < QMAX + QEXTRA; i++) held += park_claim_held(park_claim_key("default", qn[i])) ? 1 : 0;
            CHECK(held >= QMAX - 8 && held <= QMAX);                                                      /* (a mark for each that waits, none for the ones that were refused) */
            for (int i = 0; i < 1500 && ST("fetchq", "queued") != 0; i++) {
                park_key_t kk;
                for (int ww = 0; ww < GS_W; ww++) while (park_wake_pop(park_wake_ring(ww), &kk)) {}
                usleep(5000);
            }
            CHECK(ST("fetchq", "queued") == 0 && ST("fetchq", "queue_dropped") == d0 + QMAX);
            int left = 0;
            for (int i = 0; i < QMAX + QEXTRA; i++) left += park_claim_held(park_claim_key("default", qn[i])) ? 1 : 0;
            CHECK(left == 0 && park_places_used() == 2 && !ch_next(&fetch5, &m2, 100));
            send_failed(f5[0], &e, 0, fl[0].u.fetch_req.name, fl[0].u.fetch_req.request_id);
            send_failed(f5[0], &e, 0, fl[1].u.fetch_req.name, fl[1].u.fetch_req.request_id);
            CHECK(wait_places(0, 5000));
            drain_wakes_settled();
        }

        /* ======================================================================================================================================
         * 0.7 B2 W8: room on demand.  Above the hard limit (110% of memory-limit) a request of a worker for a zone that is out of memory is not refused: it waits in the queue
         * (holding its mark and nothing else), the ingest thread takes zones out of memory to make room (dbreg_cache_make_room(); the manager is paused here, so the evictions
         * are the ingest thread's), and the fetch is made.  The deadline is park-timeout; a reload while it waits keeps it (or sends it).  (The rules of what is taken out are
         * tested in test_db_registry.)
         * ====================================================================================================================================== */
        {
            printf("[B2 W8: room on demand]\n");
            CHECK(IS_COLD(12) && IS_COLD(13) && IS_COLD(14) && IS_COLD(15) && IS_COLD(16) && IS_COLD(17) && IS_COLD(18) && IS_COLD(19));
            drain_wakes_settled();
            dbreg_cache_test_pause(true);
            dbreg_cache_stats_t w0;
            uint64_t wlim = 0;
            const char *WCONF = "fetch-concurrency 256; park-timeout 5000;";             /* (a long time: the case of park-timeout itself has its own 400 ms below) */
            /* a limit that the zones in memory are 5% over the hard line of (resident = 115% of it) */
            #define W8_OVER(conf, conc) do { dbreg_cache_stats(&w0); wlim = w0.resident * 100 / 115; gate_cfg((conf), (conc), 0, wlim); \
                                             CHECK(dbreg_cache_over_limit()); } while (0)
            W8_OVER(WCONF, 256);

            /* room is made at once: the request is not refused and not kept waiting; the fetch goes to the loader, the zones in memory are under the hard line */
            {
                usleep(60000);                                                       /* (the thread does not make room more often than every 10 ms when that did not help) */
                unsigned long long ev0 = ST("cache", "evictions"), re0 = ST("cache", "room_evictions"), sh0 = ST("cache", "shed"), wt0 = ST("cache", "room_waits");
                CHECK(worker_ask(0, COLD_EL(12), "default", cz[12], KDB_FETCH_FULL) == 1);
                CHECK(req_next(&fetch5, &m, 5000) && strcmp(m.u.fetch_req.name, cz[12]) == 0 && m.u.fetch_req.mode == KDB_FETCH_FULL);
                CHECK(!dbreg_cache_over_limit());
                CHECK(ST("cache", "evictions") > ev0 && ST("cache", "room_evictions") > re0 && ST("cache", "shed") == sh0 && ST("cache", "room_waits") == wt0);
                if (park_wake_pending(park_wake_ring(0)) || park_places_used() != 1) printf("    (room: wake pending %d, places %u)\n", (int)park_wake_pending(park_wake_ring(0)), (unsigned)park_places_used());
                CHECK(!park_wake_pending(park_wake_ring(0)) && park_places_used() == 1 && NOT_CLAIMED(park_claim_key("default", cz[12])));
                int zi = 0;
                CHECK(sscanf(cz[12], "z%d", &zi) == 1);
                send_zone(f5[0], &e, 0, cz[12], 1, m.u.fetch_req.request_id, 1000 + zi);
                CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", cz[12]) && !k.failed && wait_places(0, 2000));
                CHECK(ST("cache", "room_waiting") == 0 && ST("fetchq", "queued") == 0);
                (void)dbreg_test_evict("default", cz[12]);
                drain_wakes();
            }

            /* no room can be made yet (the room is paused): the request waits and holds its claim and nothing else; a worker that asks for the same zone without a claim is dropped
             * (the claim speaks for it); at the first tick after room can be made the fetch is made, and both workers are woken when the zone is in */
            {
                W8_OVER(WCONF, 256);
                dbreg_cache_test_room_pause(true);
                unsigned long long sh0 = ST("cache", "shed"), wt0 = ST("cache", "room_waits"), to0 = ST("cache", "room_timeouts");
                uint64_t key13 = park_claim_key("default", cz[13]);
                const int64_t t13 = mono_ms();
                CHECK(worker_ask(0, COLD_EL(13), "default", cz[13], KDB_FETCH_FULL) == 1);
                usleep(150000);
                CHECK(!ch_next(&fetch5, &m2, 100));
                CHECK(ST("cache", "room_waiting") == 1 && ST("cache", "room_waits") == wt0 + 1 && ST("fetchq", "queued") == 1 && park_places_used() == 0 && park_claim_held(key13));
                CHECK(fetch_gate("default", COLD_EL(13)) == FETCH_GATE_ASK);                      /* (claimed: parks without a claim) */
                CHECK(park_fetch_request(1, "default", cz[13], KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
                usleep(100000);
                CHECK(ST("cache", "room_waiting") == 1 && ST("cache", "room_waits") == wt0 + 1 && ST("fetchq", "queued") == 1);   /* (a duplicate, dropped) */
                CHECK(!park_wake_pending(park_wake_ring(0)) && !park_wake_pending(park_wake_ring(1)) && ST("cache", "shed") == sh0);
                const int64_t dt13 = mono_ms() - t13;
                dbreg_cache_test_room_pause(false);
                {
                    const bool sent = req_next(&fetch5, &m, 5000) && strcmp(m.u.fetch_req.name, cz[13]) == 0;
                    CHECK(sent);
                    if (!sent || ST("cache", "room_timeouts") != to0)              /* (CI flake row 22: under TSan and -j 8 the steps above took more than the 400 ms of park-timeout) */
                        printf("  cz[13]: %lld ms from the ask to the room (park-timeout 5000 ms), room_timeouts %llu (before %llu), room_waiting %llu, queued %llu\n",
                               (long long)dt13, ST("cache", "room_timeouts"), to0, ST("cache", "room_waiting"), ST("fetchq", "queued"));
                }
                CHECK(!dbreg_cache_over_limit() && ST("cache", "room_waiting") == 0 && ST("fetchq", "queued") == 0 && park_places_used() == 1 && NOT_CLAIMED(key13));
                CHECK(ST("cache", "room_timeouts") == to0);
                int zi = 0;
                CHECK(sscanf(cz[13], "z%d", &zi) == 1);
                send_zone(f5[0], &e, 0, cz[13], 1, m.u.fetch_req.request_id, 1000 + zi);
                CHECK(wake_ring_next(0, &k1, 5000) && !k1.failed && wake_ring_next(1, &k1, 5000) && park_key_is(&k1, "default", cz[13]) && !k1.failed);
                CHECK(wait_places(0, 2000));
                (void)dbreg_test_evict("default", cz[13]);
                drain_wakes();
            }

            /* no room before park-timeout (400 ms): the request is dropped (the mark goes, nothing is fetched, it is not counted as shed, the workers are woken, not failed) */
            {
                W8_OVER("fetch-concurrency 256; park-timeout 400;", 256);
                dbreg_cache_test_room_pause(true);
                unsigned long long sh0 = ST("cache", "shed"), to0 = ST("cache", "room_timeouts"), d0 = ST("fetchq", "queue_dropped");
                uint64_t key14 = park_claim_key("default", cz[14]);
                int64_t t0 = mono_ms();
                CHECK(worker_ask(0, COLD_EL(14), "default", cz[14], KDB_FETCH_FULL) == 1);
                usleep(150000);
                CHECK(ST("cache", "room_waiting") == 1 && park_places_used() == 0 && park_claim_held(key14));
                for (int i = 0; i < 400 && ST("cache", "room_waiting") != 0; i++) usleep(10000);
                int64_t dt = mono_ms() - t0;
                CHECK(ST("cache", "room_waiting") == 0 && ST("fetchq", "queued") == 0 && dt >= 380 && dt < 3000);
                CHECK(ST("cache", "room_timeouts") == to0 + 1 && ST("fetchq", "queue_dropped") == d0 + 1 && park_places_used() == 0 && NOT_CLAIMED(key14) && ST("cache", "shed") == sh0);
                CHECK(wake_ring_next(0, &k1, 2000) && !k1.failed && park_key_is(&k1, "default", cz[14]) && !ch_next(&fetch5, &m2, 100));
                dbreg_cache_test_room_pause(false);
                drain_wakes();
            }

            /* a reload while a request waits for room: nothing is lost or leaked.  A reload that changes fetch-concurrency or sets a rate leaves it waiting (its mark, the room
             * counters, no place held); one that takes memory-limit away sends it (no room is needed: the zones are not limited); the places, the mark and the queue are
             * clean at the end, the fetch's answer wakes the workers */
            {
                W8_OVER("fetch-concurrency 256; park-timeout 5000;", 256);                  /* (a long time: the reloads below take a while) */
                dbreg_cache_test_room_pause(true);
                unsigned long long sh0 = ST("cache", "shed"), wt0 = ST("cache", "room_waits"), d0 = ST("fetchq", "queue_dropped");
                uint64_t key15 = park_claim_key("default", cz[15]);
                CHECK(worker_ask(0, COLD_EL(15), "default", cz[15], KDB_FETCH_FULL) == 1);
                usleep(100000);
                CHECK(ST("cache", "room_waiting") == 1 && ST("fetchq", "queued") == 1 && park_places_used() == 0);
                gate_cfg("fetch-concurrency 3; park-timeout 5000;", 3, 0, wlim);                  /* (a reload: another concurrency and a longer time) */
                usleep(150000);
                CHECK(ST("cache", "room_waiting") == 1 && ST("fetchq", "queued") == 1 && ST("cache", "room_waits") == wt0 + 1 && park_claim_held(key15) && park_places_used() == 0);
                gate_cfg("fetch-concurrency 3; fetch-rate 50; park-timeout 5000;", 3, 50, wlim);   /* (a rate) */
                usleep(150000);
                CHECK(ST("cache", "room_waiting") == 1 && ST("fetchq", "queued") == 1 && park_claim_held(key15) && !ch_next(&fetch5, &m2, 50));
                CHECK(!park_wake_pending(park_wake_ring(0)) && ST("cache", "shed") == sh0 && ST("fetchq", "queue_dropped") == d0);
                gate_cfg("fetch-concurrency 3; park-timeout 5000;", 3, 0, 0);                      /* (memory-limit away: no room is needed) */
                CHECK(req_next(&fetch5, &m, 5000) && strcmp(m.u.fetch_req.name, cz[15]) == 0);
                CHECK(ST("fetchq", "queued") == 0 && NOT_CLAIMED(key15) && park_places_used() == 1);      /* (0.7: a fetch holds a place of fetch-concurrency with no memory-limit too) */
                send_failed(f5[0], &e, 0, cz[15], m.u.fetch_req.request_id);
                CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", cz[15]) && k.failed && ST("fetchq", "in_flight") == 0);
                dbreg_cache_test_room_pause(false);
                drain_wakes();
            }

            /* fetch-concurrency 2 and no room: the requests wait for the room (not for the places: none is held), two queries and a transfer; when room can be made they go out in
             * the order they came, two at a time, the third when a place is free */
            {
                W8_OVER("fetch-concurrency 2; park-timeout 3000;", 2);
                dbreg_cache_test_room_pause(true);
                unsigned long long sh0 = ST("cache", "shed"), wt0 = ST("cache", "room_waits");
                CHECK(worker_ask(0, COLD_EL(16), "default", cz[16], KDB_FETCH_FULL) == 1 && worker_ask(0, COLD_EL(17), "default", cz[17], KDB_FETCH_FULL) == 1);
                for (int i = 0; i < 400 && ST("fetchq", "queued") != 2; i++) usleep(5000);          /* (the thread takes the rings and the transfer slots in turns, not in the order of the asks: one request at a time reaches it, so that the queue has the order below) */
                CHECK(worker_ask(1, COLD_EL(18), "default", cz[18], KDB_FETCH_FULL) == 1);
                for (int i = 0; i < 400 && ST("fetchq", "queued") != 3; i++) usleep(5000);
                CHECK(park_fetch_request_any("default", cz[19], KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
                for (int i = 0; i < 400 && ST("fetchq", "queued") != 4; i++) usleep(5000);
                CHECK(ST("fetchq", "queued") == 4 && ST("cache", "room_waiting") >= 1 && ST("cache", "room_waits") >= wt0 + 1 && park_places_used() == 0 && ST("cache", "shed") == sh0);
                drain_wakes();
                dbreg_cache_test_room_pause(false);
                kdb_msg_t r16, r17, r18, r19;
                CHECK(req_next(&fetch5, &r16, 5000) && req_next(&fetch5, &r17, 5000) && park_places_used() == 2);
                CHECK(strcmp(r16.u.fetch_req.name, cz[16]) == 0 && strcmp(r17.u.fetch_req.name, cz[17]) == 0);                 /* (the oldest first) */
                CHECK(!ch_next(&fetch5, &m2, 150) && ST("fetchq", "queued") == 2 && !dbreg_cache_over_limit());
                send_failed(f5[0], &e, 0, r16.u.fetch_req.name, r16.u.fetch_req.request_id);
                CHECK(req_next(&fetch5, &r18, 5000) && strcmp(r18.u.fetch_req.name, cz[18]) == 0);
                send_failed(f5[0], &e, 0, r17.u.fetch_req.name, r17.u.fetch_req.request_id);
                CHECK(req_next(&fetch5, &r19, 5000) && strcmp(r19.u.fetch_req.name, cz[19]) == 0);
                send_failed(f5[0], &e, 0, r18.u.fetch_req.name, r18.u.fetch_req.request_id);
                send_failed(f5[0], &e, 0, r19.u.fetch_req.name, r19.u.fetch_req.request_id);
                CHECK(wait_places(0, 2000) && ST("fetchq", "queued") == 0 && ST("cache", "room_waiting") == 0 && ST("cache", "shed") == sh0);
                drain_wakes();
            }
            #undef W8_OVER
            dbreg_cache_test_room_pause(false);
            dbreg_cache_test_pause(false);
            gate_cfg("fetch-concurrency 256; memory-limit 1024g;", 256, 0, 0);
            drain_wakes();
        }

        /* 256 places of fetch-concurrency with a summary in flight (a summary takes no place): the last place, then a request that waits for one (0.7 first-fill latency: 512 slots of the table) */
        gate_cfg("fetch-concurrency 256; memory-limit 1024g;", 256, 0, 0);
        {
            static char names[256][24];
            static uint64_t ids[256];
            unsigned long long t0 = ST("fetchq", "table_full");
            int got = 0, nsent = 0;
            CHECK(park_fetch_request(0, "default", cz[NC - 1], KDB_FETCH_PRIO_QUERY, KDB_FETCH_SUMMARY));
            CHECK(req_next(&fetch5, &m, 5000) && m.u.fetch_req.mode == KDB_FETCH_SUMMARY);
            snprintf(names[got], sizeof(names[0]), "%s", m.u.fetch_req.name);
            ids[got++] = m.u.fetch_req.request_id;
            for (int i = 20; i < 20 + 255; i++) {
                CHECK(IS_COLD(i));
                CHECK(worker_ask(0, COLD_EL(i), "default", cz[i], KDB_FETCH_FULL) == 1);
                nsent++;
                if (nsent % 100 == 0 || i == 20 + 254) {
                    while (got < 1 + nsent && req_next(&fetch5, &m, 5000)) {
                        snprintf(names[got], sizeof(names[0]), "%s", m.u.fetch_req.name);
                        ids[got++] = m.u.fetch_req.request_id;
                    }
                }
            }
            CHECK(got == 256 && park_places_used() == 255 && ST("fetchq", "in_flight") == 256);
            drain_wakes();
            /* (0.7 first-fill latency) the table has 512 slots, room for the fill's 256 bodies beside fetch-concurrency: the 256th query takes the last place and goes out; the 257th finds
             * every place taken and waits for one (it is not refused: before the store, table_full and "not ready"), and goes out when a fetch of a query is answered */
            CHECK(IS_COLD(300) && worker_ask(0, COLD_EL(300), "default", cz[300], KDB_FETCH_FULL) == 1);
            CHECK(req_next(&fetch5, &m2, 5000) && strcmp(m2.u.fetch_req.name, cz[300]) == 0 && park_places_used() == 256 && ST("fetchq", "in_flight") == 257);
            const uint64_t id300 = m2.u.fetch_req.request_id;
            CHECK(IS_COLD(301) && worker_ask(0, COLD_EL(301), "default", cz[301], KDB_FETCH_FULL) == 1);
            for (int i = 0; i < 5000 && ST("fetchq", "queued") != 1; i++) usleep(2000);
            CHECK(ST("fetchq", "queued") == 1 && ST("fetchq", "table_full") == t0 && !ch_next(&fetch5, &m2, 200) && park_claim_held(park_claim_key("default", cz[301])));
            send_failed(f5[0], &e, 0, cz[300], id300);                                                        /* (a query's fetch is answered: its place is free) */
            CHECK(req_next(&fetch5, &m2, 5000) && strcmp(m2.u.fetch_req.name, cz[301]) == 0 && ST("fetchq", "queued") == 0 && NOT_CLAIMED(park_claim_key("default", cz[301])));
            send_failed(f5[0], &e, 0, cz[301], m2.u.fetch_req.request_id);
            CHECK(wait_places(255, 2000) && ST("fetchq", "table_full") == t0);
            for (int i = 0; i < got; i++) {
                send_failed(f5[0], &e, 0, names[i], ids[i]);
                if (i % 32 == 31) drain_wakes();
            }
            CHECK(wait_places(0, 5000));
            for (int i = 0; i < 100 && ST("fetchq", "in_flight") != 0; i++) usleep(20000);
            CHECK(ST("fetchq", "in_flight") == 0 && ST("fetchq", "peak") == 257);
            drain_wakes();
        }

        /* a reload that changes fetch-concurrency while fetches are in flight: nothing is taken away or given twice; a lower limit takes effect as the places come back; the
         * request that came meanwhile waits for a place and goes out when one is free (it is not refused) */
        gate_cfg("fetch-concurrency 8; park-timeout 5000; memory-limit 1024g;", 8, 0, 0);
        {
            static char names[8][24];
            static uint64_t ids[8];
            for (int i = 0; i < 8; i++) {
                CHECK(IS_COLD(40 + i) && worker_ask(0, COLD_EL(40 + i), "default", cz[40 + i], KDB_FETCH_FULL) == 1);
                CHECK(req_next(&fetch5, &m, 5000));
                snprintf(names[i], sizeof(names[0]), "%s", m.u.fetch_req.name);
                ids[i] = m.u.fetch_req.request_id;
            }
            CHECK(park_places_used() == 8 && !park_place_take());
            gate_cfg("fetch-concurrency 3; park-timeout 5000; memory-limit 1024g;", 3, 0, 0);
            CHECK(park_places_used() == 8 && !park_place_take() && worker_ask(0, COLD_EL(60), "default", cz[60], KDB_FETCH_FULL) == 1);
            for (int i = 0; i < 5000 && ST("fetchq", "queued") != 1; i++) usleep(2000);
            CHECK(ST("fetchq", "queued") == 1 && !ch_next(&fetch5, &m2, 100));
            for (int i = 0; i < 5; i++) send_failed(f5[0], &e, 0, names[i], ids[i]);
            CHECK(wait_places(3, 3000) && !park_place_take() && !ch_next(&fetch5, &m2, 150) && ST("fetchq", "queued") == 1);     /* (as many as the new limit: none free) */
            send_failed(f5[0], &e, 0, names[5], ids[5]);
            CHECK(req_next(&fetch5, &m, 5000) && strcmp(m.u.fetch_req.name, cz[60]) == 0);                      /* (a place was free: the request that waited goes) */
            CHECK(wait_places(3, 3000) && ST("fetchq", "queued") == 0);
            gate_cfg("fetch-concurrency 5; park-timeout 5000; memory-limit 1024g;", 5, 0, 0);
            CHECK(park_place_take() && park_place_take() && !park_place_take() && park_places_used() == 5);      /* (3 in flight, 2 more) */
            park_place_give();
            park_place_give();
            send_failed(f5[0], &e, 0, names[6], ids[6]);
            send_failed(f5[0], &e, 0, names[7], ids[7]);
            send_failed(f5[0], &e, 0, m.u.fetch_req.name, m.u.fetch_req.request_id);
            CHECK(wait_places(0, 3000));
            drain_wakes();
        }

        /* the loader goes away with fetches in flight (a restarted loader asks them again; a loader without a fetch stream fails them): the places are not lost */
        gate_cfg("fetch-concurrency 16; memory-limit 1024g;", 16, 0, 0);
        {
            for (int i = 0; i < 4; i++) {
                CHECK(IS_COLD(70 + i) && worker_ask(0, COLD_EL(70 + i), "default", cz[70 + i], KDB_FETCH_FULL) == 1);
                CHECK(req_next(&fetch5, &m, 5000));
            }
            CHECK(park_places_used() == 4);
            int a6[2], f6[2];
            CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, a6) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, f6) == 0);
            hand_over(c[0], a6[1], f6[1]);                                                  /* a restarted loader: the same requests again on the new stream */
            static ch_t fetch6;
            ch_init_fetch(&fetch6, f6[0], KDB_FROM_BACKEND);
            send_hello(a6[0], &e);
            kdb_msg_t again[4];
            for (int i = 0; i < 4; i++) CHECK(req_next(&fetch6, &again[i], 5000));
            CHECK(park_places_used() == 4);
            for (int i = 0; i < 2; i++) send_failed(f6[0], &e, 0, again[i].u.fetch_req.name, again[i].u.fetch_req.request_id);
            CHECK(wait_places(2, 3000));
            int a7[2];
            CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, a7) == 0);
            hand_over(c[0], a7[1], -1);                                                     /* a loader with no fetch stream: what is in flight is failed */
            CHECK(wait_places(0, 5000));
            for (int i = 0; i < 100 && ST("fetchq", "in_flight") != 0; i++) usleep(20000);
            CHECK(ST("fetchq", "in_flight") == 0);
            drain_wakes();
            /* (the stream is gone: a request is failed at once, its place goes back at once) */
            CHECK(worker_ask(0, COLD_EL(74), "default", cz[74], KDB_FETCH_FULL) == 1);
            CHECK(wake_next(&k, 5000) && k.failed && wait_places(0, 3000) && ST("fetchq", "queued") == 0);
            int a8[2], f8[2];
            CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, a8) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, f8) == 0);
            hand_over(c[0], a8[1], f8[1]);                                                  /* and a fetch stream again for the stress below */
            ch_init_fetch(&fetch5, f8[0], KDB_FROM_BACKEND);
            send_hello(a8[0], &e);
            f5[0] = f8[0];
            usleep(100000);
            drain_wakes();
        }

        /* four workers against the ingest thread: every request that is made is one with a claim or one without; none is refused; whatever the ingest thread does with it (dedupe,
         * queue, FETCH_REQ, failed) no place or mark is left behind and the places in use never go over the limit */
        gate_cfg("fetch-concurrency 8; park-timeout 5000; memory-limit 1024g;", 8, 0, 0);
        {
            for (int i = 0; i < GS_Z; i++) {
                snprintf(g_gs_zone[i], sizeof(g_gs_zone[0]), "%s", cz[100 + i]);
                g_gs_el[i] = COLD_EL(100 + i);
                CHECK(g_gs_el[i] != NULL);
            }
            atomic_store(&g_gs_done, 0);
            atomic_store(&g_gs_claimed, 0);
            atomic_store(&g_gs_plain, 0);
            atomic_store(&g_gs_ringfull, 0);
            unsigned long long shed0 = ST("cache", "shed"), is0 = ST("fetch", "issued"), rate0 = ST("fetch", "refused_by_rate");
            pthread_t th[GS_W];
            for (long w = 0; w < GS_W; w++) pthread_create(&th[w], NULL, gs_worker, (void *)(intptr_t)w);
            uint64_t answered = 0;
            uint32_t maxused = 0;
            int quiet = 0;
            while (atomic_load(&g_gs_done) < GS_W || quiet < 20) {
                if (req_next(&fetch5, &m, 5)) {
                    send_failed(f5[0], &e, 0, m.u.fetch_req.name, m.u.fetch_req.request_id);
                    answered++;
                    quiet = 0;
                } else if (atomic_load(&g_gs_done) >= GS_W && !park_fetch_pending() && ST("fetchq", "queued") == 0) {
                    quiet++;
                }
                if (park_places_used() > maxused) maxused = park_places_used();
            }
            for (int w = 0; w < GS_W; w++) pthread_join(th[w], NULL);
            for (int i = 0; i < 200 && (park_places_used() != 0 || ST("fetchq", "in_flight") != 0); i++) usleep(20000);
            unsigned long long shed1 = ST("cache", "shed"), is1 = ST("fetch", "issued"), rate1 = ST("fetch", "refused_by_rate");
            printf("  %llu requests with a claim, %llu without, %llu ring full; %llu fetches issued, %llu answered; most places used at once %u; peak in flight %llu, queue peak %llu, waited %llu\n",
                   (unsigned long long)atomic_load(&g_gs_claimed), (unsigned long long)atomic_load(&g_gs_plain), (unsigned long long)atomic_load(&g_gs_ringfull), is1 - is0,
                   (unsigned long long)answered, maxused, ST("fetchq", "peak"), ST("fetchq", "queue_peak"), ST("fetchq", "waited"));
            CHECK(park_places_used() == 0 && ST("fetchq", "in_flight") == 0 && ST("fetchq", "queued") == 0);
            for (int i = 0; i < GS_Z; i++) CHECK(NOT_CLAIMED(park_claim_key("default", g_gs_zone[i])));       /* (every claim ended: no mark is left) */
            CHECK(maxused <= 8);
            CHECK(atomic_load(&g_gs_claimed) > 0 && is1 > is0 && ST("fetchq", "waited") > 0);
            CHECK(shed1 == shed0 && rate1 == rate0);                                      /* (nothing was refused: the requests waited) */
            CHECK(answered >= is1 - is0);
            drain_wakes();
        }

        /* -- both streams busy while requests of queries wait (the first fill under load): a pass over a stream that yields to the requests leaves frames in its framer, which
         *    points into the bytes it was fed.  The two streams read into one buffer, so the read of the other stream overwrote those frames and the stream was closed
         *    ("bad magic"; the fetch stream then stayed closed).  Each stream has its own buffer now: thousands of frames on both, a yield after every one, and both go on. */
        {
            int a9[2], f9[2];
            CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, a9) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, f9) == 0);
            hand_over(c[0], a9[1], f9[1]);
            static ch_t main9, fetch9;
            ch_init(&main9, a9[0], KDB_FROM_BACKEND);
            ch_init_fetch(&fetch9, f9[0], KDB_FROM_BACKEND);
            kdb_enc_begin(&e, KDB_T_HELLO);
            kdb_enc_u16(&e, 1, KDB_VERSION); kdb_enc_str(&e, 2, "test-loader"); kdb_enc_str(&e, 3, "sqlite3"); kdb_enc_u32(&e, 4, 4243); kdb_enc_u32(&e, 5, KDB_FEAT_IMAGE); kdb_enc_u32(&e, 6, ZONE_IMAGE_VERSION);
            kdb_enc_end(&e);
            ch_send(a9[0], &e);
            CHECK(ch_next(&main9, &m, 5000) && m.type == KDB_T_CONFIG);
            CHECK(ch_next(&main9, &m, 5000) && m.type == KDB_T_DEBUG);
            enum { YN = 6000 };
            kdb_enc_t eb, ef;                                  /* the first stream: AUTO_STATUS with no entry (12 bytes each); the fetch stream: ZONE_FAILED of no request (discarded) */
            kdb_enc_init(&eb);
            kdb_enc_init(&ef);
            for (int i = 0; i < YN; i++) {
                kdb_enc_begin(&eb, KDB_T_AUTO_STATUS);
                kdb_enc_end(&eb);
                kdb_enc_begin(&ef, KDB_T_ZONE_FAILED);
                kdb_enc_u16(&ef, 1, 0); kdb_enc_name(&ef, 2, "nobody.yield.test."); kdb_enc_i64(&ef, 3, 0); kdb_enc_str(&ef, 4, "no such zone in the database");
                kdb_enc_u64(&ef, 5, 0x7f000000ull + (uint64_t)i);
                kdb_enc_end(&ef);
            }
            CHECK(!eb.err && !ef.err);
            atomic_store(&g_ing_yield_ns, 0);
            atomic_store(&g_yw_stop, false);
            pthread_t yt;
            pthread_create(&yt, NULL, yield_worker, NULL);
            size_t ob = 0, of = 0;
            bool wok = true;
            while (wok && (ob < eb.len || of < ef.len)) {      /* a few KB at a time on each stream in turn: the ingest thread always has frames of both */
                for (int s = 0; s < 2 && wok; s++) {
                    kdb_enc_t *q = s ? &ef : &eb;
                    size_t *o = s ? &of : &ob;
                    size_t n = q->len - *o > 4096 ? 4096 : q->len - *o;
                    while (n > 0) {
                        ssize_t w = send(s ? f9[0] : a9[0], q->buf + *o, n, MSG_NOSIGNAL);
                        if (w < 0 && errno == EINTR) continue;
                        if (w <= 0) {                             /* (the Backend closed the stream: the defect) */
                            wok = false;
                            break;
                        }
                        *o += (size_t)w;
                        n -= (size_t)w;
                    }
                }
            }
            CHECK(wok && ob == eb.len && of == ef.len);
            kdb_enc_free(&eb);
            kdb_enc_free(&ef);
            usleep(300000);                                    /* (what is in the sockets is read, with the worker still asking) */
            atomic_store(&g_yw_stop, true);
            pthread_join(yt, NULL);
            atomic_store(&g_ing_yield_ns, 1000000);
            usleep(100000);
            park_key_t kk;
            while (park_wake_pop(park_wake_ring(1), &kk)) {}
            drain_wakes();
            /* the fetch stream is the same one: a request goes out on it and its answer is taken */
            CHECK(IS_COLD(76) && worker_ask(0, COLD_EL(76), "default", cz[76], KDB_FETCH_FULL) == 1);
            CHECK(req_next(&fetch9, &m, 5000) && strcmp(m.u.fetch_req.name, cz[76]) == 0 && !fetch9.eof);
            send_failed(f9[0], &e, 0, cz[76], m.u.fetch_req.request_id);
            CHECK(wake_next(&k, 5000) && park_key_is(&k, "default", cz[76]) && k.failed && wait_places(0, 3000));
            /* and so is the first stream */
            klog_set_debug_level(2);
            db_ingest_debug_changed();
            CHECK(ch_next(&main9, &m, 5000) && m.type == KDB_T_DEBUG && m.u.debug.level == 2 && !main9.eof);
            klog_set_debug_level(0);
            db_ingest_debug_changed();
            CHECK(ch_next(&main9, &m, 5000) && m.type == KDB_T_DEBUG && m.u.debug.level == 0);
            close(a9[0]);
            close(f9[0]);
            usleep(100000);
            drain_wakes();
        }
        for (int w = 1; w < GS_W; w++) park_unregister_worker(w);
        gate_cfg("", 16, 0, 0);
        #undef COLD_EL
        #undef IS_COLD
        #undef ST
    }

    test_batch_cut(c[0], &e);
    test_views_change(c[0], &e);
    usleep(300000);
    gc_snapshot_wait_idle();                          /* (the cleanup threads of the retired snapshots are joined, as the manager does before it forks) */
    printf("  zones built: %u of a batch, %u for a query, %u for the fill\n", g_jobs_seen[0][0][1], g_jobs_seen[1][0][0], g_jobs_seen[1][1][1]);
    CHECK(g_jobs_seen[0][0][1] > 0 && g_jobs_seen[1][0][0] > 0);
    CHECK(g_jobs_seen[0][0][0] == 0 && g_jobs_seen[0][1][0] == 0 && g_jobs_seen[1][0][1] == 0 && g_jobs_seen[1][1][0] == 0);
    printf("\n%d checks, %d failed\n", g_checks, g_failed);
    if (g_failed) return 1;
    printf("=== test_db_fetch: all checks passed ===\n");
    return 0;
}
