/*
 * test_db_store.c - the zone store in the server (0.7 store S2): dns_db_store.c with the real db ingest thread, dns_park.c and dns_snapshot_rcu.c.
 *
 * The test is the loader (a stream and a fetch stream, as test_db_fetch.c) and a worker (it asks for attaches as udp_park() does).  Cases:
 *   1. write-through: zones that a batch installs are in the store (stored, serial, source id, digest, image bytes); the same version again is not written again;
 *      a zone the database deletes is deleted from the store
 *   2. attach: a zone taken out of memory is attached from the store at the worker's request: it wakes the worker, the loader is not asked, and the answers
 *      (a set of queries, whole messages) are the bytes of the answers before the zone left memory
 *   3. accounting: what the version counts for memory-limit when it is attached is given back when it is freed (the totals return to where they were, never below
 *      zero), the image is given back to the store (no version is live afterwards)
 *   4. stale (another serial in the directory), missing (no record), damaged (a byte of the record changed): the attach falls back to the fetch (the queries that wait
 *      get a retry key, the loader gets the request); a damaged record is set back to "known" and written again by the install
 *   5. a version that is attached is read by another thread while the zone is taken out of memory and attached again, over and over (TSan, ASan)
 *   6. (0.7 WP7b, the processes proto0, proto1, proto2: run_proto()) the store protocol: the loader's manifest and changes against the store: a first fill from an empty store, the
 *      bodies fetched in the background and by a query, changes (stamps, unstamped zones, forced reload, delete by id and by name, rename), the sweep, the mass-delete guard and its
 *      release by a forced pass, an incomplete pass, secondary zones, the cursor and the identity kept in the store and sent in CONFIG, and a restart (a new process on the store left
 *      by a process that was not stopped): only the interrupted work is asked for, and only the changes after the cursor are applied
 * The store is in MAP mode; run with the argument `copy` for COPY mode (main() runs both when it is started without one).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <inttypes.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <pthread_np.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdint.h>
#include <stdbool.h>
#include <syslog.h>
#include <sys/types.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include "dns_alias.h"
#include "dns_catalog_zone.h"
#include "dns_config_parser.h"
#include "dns_db_ingest.h"
#include "dns_db_recon.h"
#include "dns_db_store.h"
#include "dns_db_stream.h"
#include "dns_notify.h"
#include "dns_epoch_rcu.h"
#include "dns_park.h"
#include "dns_query_engine.h"
#include "dns_server_internal.h"
#include "dns_snapshot_rcu.h"
#include "dns_store.h"
#include "dns_store_status.h"
#include "dns_utils.h"
#include "dns_xfr_state.h"
#include "dns_xfr_store.h"
#include "dns_zone_image.h"
#include "db/zimg_msgs.h"
#include "dns_zone_image.h"

static int g_checks = 0, g_failed = 0;
static void pace_say(void);                                            /* after a failure: did the machine stand still? */
#define CHECK(cond) do { g_checks++; if (!(cond)) { g_failed++; \
    printf("  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond); pace_say(); } } while (0)
#define CHECK_MSG(cond, ...) do { g_checks++; if (!(cond)) { g_failed++; \
    printf("  [FAIL] %s:%d: %s: ", __FILE__, __LINE__, #cond); printf(__VA_ARGS__); printf("\n"); pace_say(); } } while (0)

/* An allocation that fails on demand, for the thread that asks (the Makefile links this binary with -Wl,--wrap=calloc): the retire node of a zone element is a calloc() in zone_retire_object(),
 * and when it fails store_retire_locked() waits for the grace period and frees the element at once.  Every other thread allocates as it did. */
void *__real_calloc(size_t n, size_t sz);
static _Thread_local bool t_fail_calloc;
static _Thread_local unsigned t_failed_callocs;
void *__wrap_calloc(size_t n, size_t sz) {
    if (t_fail_calloc) {
        t_failed_callocs++;
        return NULL;
    }
    return __real_calloc(n, sz);
}

/* The monotonic clock of a machine that has just started, for the thread that says so (nanoseconds since the start; 0: the clock as it is).
 * The runtime of ThreadSanitizer calls it too, through the same --wrap, while it starts and before the state of the thread is there: the function must not be instrumented
 * (no_sanitize_thread is not enough, clang keeps the function entry and exit with it). */
#ifndef __has_attribute
#define __has_attribute(x) 0
#endif
#if __has_attribute(disable_sanitizer_instrumentation)
#define NOT_INSTRUMENTED __attribute__((disable_sanitizer_instrumentation))
#elif __has_attribute(no_sanitize_thread)
#define NOT_INSTRUMENTED __attribute__((no_sanitize_thread))
#else
#define NOT_INSTRUMENTED
#endif
int __real_clock_gettime(clockid_t id, struct timespec *ts);
int __wrap_clock_gettime(clockid_t id, struct timespec *ts);
static _Thread_local int64_t t_uptime_ns;

/* The clock of the test.  The test plays the loader, and many cases judge times: a loader that says nothing for 8 s is away, one that is slow is not; a zone is not asked for in a window.  On a machine that
 * stands still (no CPU for a while, a disk that takes 16 s for one fsync()) the loader of the test was silent itself, and the server was right to take it for away: the case failed.  So the monotonic clock of
 * the whole process (the server's and the test's) goes only while the three that such a case needs do run: the thread of the test (PACE_TEST), the ingest thread (PACE_ING) and the disk.  Each thread says
 * until when it need not be heard of; past that, and while an operation of the disk takes longer than PACE_IDLE_NS, the clock goes at 1/PACE_SLOW of its speed.  (It does not stop: a thread that waits for a
 * time goes on.)  A server that loses a request or takes a loader for away too early does so by this clock too: nothing is allowed to it.  (What one call holds the thread of the test for counts in full up
 * to about 100 ms only: a check of such a time has a bound below that.)
 * The silence of the ingest thread is the machine's fault for PACE_ING_MAX_NS at a time only: when the thread of the clock runs and no operation of the disk is on its way it is the server that holds it up, and
 * the clock goes on; after PACE_DEAD_NS the test ends with a line.
 * A thread of its own moves the clock on every few milliseconds, and nobody waits for anybody here: with a lock the ingest thread waited up to 2 s for a store thread that had lost the CPU in it. */
enum { PACE_TEST, PACE_ING, PACE_N };
#define PACE_SLOW 32
#define PACE_HELD 1024                                                 /* ... and at 1/PACE_HELD between pace_hold(true) and pace_hold(false): nothing that the server does at times of its own comes in between */
#define PACE_IDLE_NS 200000000LL                                       /* what each may be silent for */
#define PACE_ANSWER_NS 500000000LL                                     /* ... and the test while it waits for an answer that depends on the disk */
#define PACE_TICK_NS 5000000LL
#define PACE_STEP_NS 50000000LL                                        /* without a new step the clock stands still after this */
#define PACE_ING_MAX_NS 1000000000LL
#define PACE_DEAD_NS 2000000000LL                                       /* (8 tests at a time beside busy loops: at most 75 ms in 679 processes) */
#define PACE_LATE_NS 100000000LL                                       /* a step that comes later than this: the machine stands still */
#define PACE_OPS 64
#define PACE_RING 256
static bool g_pace_on;                                                 /* (set before there is another thread) */
static struct { int64_t at, v, max; } g_pace_step[PACE_RING];          /* from the kernel's time `at` on the clock goes from v to v + max */
static uint64_t g_pace_n;                                              /* the last step is g_pace_step[g_pace_n % PACE_RING] */
static int64_t g_pace_until[PACE_N] = { INT64_MAX, INT64_MAX };        /* (the kernel's time) */
static int64_t g_pace_op[PACE_OPS];                                    /* when the operations of the disk that are on their way began (0: none); the oldest one counts: small writes go on beside an fsync() that hangs */
static int g_pace_wait;                                                /* the thread of the test waits for an answer of the ingest thread */
static int g_pace_hold, g_pace_held;                                   /* asked for; what the last step was made with */
static int64_t g_pace_lost_ns, g_pace_ing_ns;                          /* ...; the longest time the machine ran without the ingest thread */
static _Thread_local signed char t_pace;                               /* 0: not known, 1 + PACE_TEST, 1 + PACE_ING, -1: another thread */
NOT_INSTRUMENTED static int64_t pace_real(void) {
    struct timespec ts;
    (void)__real_clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}
/* the time now (ns) */
NOT_INSTRUMENTED static int64_t pace_now(void) {
    for (;;) {
        const uint64_t n = __atomic_load_n(&g_pace_n, __ATOMIC_ACQUIRE);
        const int64_t at = __atomic_load_n(&g_pace_step[n % PACE_RING].at, __ATOMIC_ACQUIRE), v = __atomic_load_n(&g_pace_step[n % PACE_RING].v, __ATOMIC_ACQUIRE),
                      max = __atomic_load_n(&g_pace_step[n % PACE_RING].max, __ATOMIC_ACQUIRE);
        if (__atomic_load_n(&g_pace_n, __ATOMIC_ACQUIRE) - n >= PACE_RING - 1) continue;      /* (this thread had no CPU meanwhile, and the step was written over) */
        const int64_t d = pace_real() - at;
        return v + (d < 0 ? 0 : d < max ? d : max);
    }
}
__attribute__((noreturn)) static void test_exit(int rc);
NOT_INSTRUMENTED static void *pace_thread(void *arg) {
    (void)arg;
    const struct timespec nap = { 0, PACE_TICK_NS };
    bool went = true;                                                    /* the last step was one at full speed */
    int64_t ing_slow = 0, ing_dead = 0;                                  /* since the ingest thread was heard of last: how long the clock was slow for it, how long the machine ran without it */
    for (;;) {
        nanosleep(&nap, NULL);
        const uint64_t n = __atomic_load_n(&g_pace_n, __ATOMIC_RELAXED);
        const int64_t at = g_pace_step[n % PACE_RING].at, v = g_pace_step[n % PACE_RING].v, max = g_pace_step[n % PACE_RING].max;
        const int hold = __atomic_load_n(&g_pace_hold, __ATOMIC_ACQUIRE);
        const int64_t now = pace_real();
        bool disk = false, disk_late = false;
        for (int i = 0; i < PACE_OPS; i++) {
            const int64_t b = __atomic_load_n(&g_pace_op[i], __ATOMIC_ACQUIRE);
            disk = disk || b != 0;
            disk_late = disk_late || (b != 0 && now - b > PACE_IDLE_NS);
        }
        const bool ing_late = now > __atomic_load_n(&g_pace_until[PACE_ING], __ATOMIC_ACQUIRE), runs = !disk && now - at < PACE_LATE_NS, waits = __atomic_load_n(&g_pace_wait, __ATOMIC_ACQUIRE);
        bool test_late = now > __atomic_load_n(&g_pace_until[PACE_TEST], __ATOMIC_ACQUIRE);
        if (!ing_late) ing_slow = ing_dead = 0;
        else if (runs) {
            ing_dead += now - at;
            if (ing_dead > g_pace_ing_ns) __atomic_store_n(&g_pace_ing_ns, ing_dead, __ATOMIC_RELAXED);
            if (!test_late || waits) ing_slow += now - at;
        }
        if (ing_dead > PACE_DEAD_NS) {
            printf("  [FAIL] the ingest thread has not been heard of for %d ms, while the machine ran and no operation of the disk was on its way: the server holds it up\n", (int)((PACE_IDLE_NS + PACE_DEAD_NS) / 1000000));
            test_exit(1);
        }
        const bool own = ing_late && runs && ing_slow > PACE_ING_MAX_NS;     /* (the server holds it up; the test that waits for its answer is not late by itself) */
        if (own && waits) test_late = false;
        const bool go = !hold && !disk_late && !test_late && (!ing_late || own);
        const int64_t nv = v + (went && go && now - at < max ? now - at : max);      /* (no thread has read a later time from the last step) */
        __atomic_fetch_add(&g_pace_lost_ns, now - at - (nv - v), __ATOMIC_RELAXED);
        __atomic_store_n(&g_pace_step[(n + 1) % PACE_RING].at, now, __ATOMIC_RELEASE);
        __atomic_store_n(&g_pace_step[(n + 1) % PACE_RING].v, nv, __ATOMIC_RELEASE);
        __atomic_store_n(&g_pace_step[(n + 1) % PACE_RING].max, go ? PACE_STEP_NS : PACE_TICK_NS / (hold ? PACE_HELD : PACE_SLOW), __ATOMIC_RELEASE);
        __atomic_store_n(&g_pace_n, n + 1, __ATOMIC_RELEASE);
        __atomic_store_n(&g_pace_held, hold, __ATOMIC_RELEASE);
        went = go;
    }
    return NULL;
}
static void pace_say(void) {
    const int64_t lost = __atomic_load_n(&g_pace_lost_ns, __ATOMIC_RELAXED);
    if (g_pace_on) printf("    (the clock of the test: %lld ms, it was held back for %lld ms in all)\n", (long long)(pace_now() / 1000000), (long long)(lost > 0 ? lost / 1000000 : 0));
}
/* the calling thread runs (the test's, the ingest thread), and need not be heard of for the next `idle` ns */
NOT_INSTRUMENTED static void pace_beat(int64_t idle) {
    if (g_pace_on && t_pace > 0) __atomic_store_n(&g_pace_until[t_pace - 1], pace_real() + idle, __ATOMIC_RELEASE);
}
static void pace_hold(bool on) {
    __atomic_store_n(&g_pace_hold, on, __ATOMIC_RELEASE);
    while (g_pace_on && __atomic_load_n(&g_pace_held, __ATOMIC_ACQUIRE) != (int)on) (void)usleep(1000);
}
static void pace_start(void) {
    pthread_t th;
    if (g_pace_on) return;
    g_pace_step[0].at = g_pace_step[0].v = pace_real();
    g_pace_step[0].max = PACE_STEP_NS;
    if (pthread_create(&th, NULL, pace_thread, NULL) != 0) return;       /* (the clock is the kernel's then) */
    pthread_detach(th);
    while (__atomic_load_n(&g_pace_n, __ATOMIC_ACQUIRE) == 0) (void)usleep(1000);      /* (it runs before this thread makes a fork(): ASan's takes the lock of the allocator and then the runtime linker's, a thread that starts takes them the other way round, and both hung) */
    g_pace_on = true;
    t_pace = 1 + PACE_TEST;
}
/* an operation of the disk begins; its place in g_pace_op[] (-1: none is free) */
static int pace_op_begin(void) {
    const int64_t now = pace_real();
    for (int i = 0; g_pace_on && i < PACE_OPS; i++) {
        int64_t none = 0;
        if (__atomic_compare_exchange_n(&g_pace_op[i], &none, now, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) return i;
    }
    return -1;
}
static void pace_op_end(int i) {
    if (i >= 0) __atomic_store_n(&g_pace_op[i], 0, __ATOMIC_RELEASE);
}
NOT_INSTRUMENTED int __wrap_clock_gettime(clockid_t id, struct timespec *ts) {
    int64_t t = t_uptime_ns;
#ifdef CLOCK_MONOTONIC_FAST
    const bool mono = id == CLOCK_MONOTONIC || (id == CLOCK_MONOTONIC_FAST && t == 0);
#else
    const bool mono = id == CLOCK_MONOTONIC;
#endif
    if (!mono || (t == 0 && !g_pace_on)) return __real_clock_gettime(id, ts);
    if (t == 0) {
        pace_beat(PACE_IDLE_NS);
        t = pace_now();
    }
    ts->tv_sec = (time_t)(t / 1000000000LL);
    ts->tv_nsec = (long)(t % 1000000000LL);
    return 0;
}
/* the waits until a time of that clock are waits until a time of the kernel's (a condition of CLOCK_REALTIME has a time that is years away from it, and is left as it is) */
int __real_pthread_cond_timedwait(pthread_cond_t *c, pthread_mutex_t *m, const struct timespec *at);
int __wrap_pthread_cond_timedwait(pthread_cond_t *c, pthread_mutex_t *m, const struct timespec *at);
int __wrap_pthread_cond_timedwait(pthread_cond_t *c, pthread_mutex_t *m, const struct timespec *at) {
    if (!g_pace_on) return __real_pthread_cond_timedwait(c, m, at);
    struct timespec ts;
    const int64_t left = (int64_t)at->tv_sec * 1000000000LL + at->tv_nsec - pace_now();
    if (left > 86400 * 1000000000LL || left < -86400 * 1000000000LL) return __real_pthread_cond_timedwait(c, m, at);
    const int64_t to = pace_real() + (left > 0 ? left : 0);
    ts.tv_sec = (time_t)(to / 1000000000LL);
    ts.tv_nsec = (long)(to % 1000000000LL);
    return __real_pthread_cond_timedwait(c, m, &ts);
}
/* the ingest thread sleeps: it is not heard of until its time is up (an event that wakes it earlier: its next look at the clock says so) */
int __real_kevent(int kq, const struct kevent *ch, int nch, struct kevent *ev, int nev, const struct timespec *to);
int __wrap_kevent(int kq, const struct kevent *ch, int nch, struct kevent *ev, int nev, const struct timespec *to);
int __wrap_kevent(int kq, const struct kevent *ch, int nch, struct kevent *ev, int nev, const struct timespec *to) {
    if (g_pace_on && nev > 0) {
        if (t_pace == 0) {
            char name[32] = "";
            pthread_get_name_np(pthread_self(), name, sizeof(name));
            t_pace = strcmp(name, "kd-ingest") == 0 ? 1 + PACE_ING : -1;
        }
        if (t_pace == 1 + PACE_ING) pace_beat(PACE_IDLE_NS + (to ? (int64_t)to->tv_sec * 1000000000LL + to->tv_nsec : 0));
    }
    return __real_kevent(kq, ch, nch, ev, nev, to);
}
/* the calls that may wait for the disk */
#define PACE_DISK_CALL(ret, name, params, args) \
    ret __real_##name params; \
    ret __wrap_##name params; \
    ret __wrap_##name params { \
        const int op = pace_op_begin(); \
        const ret r = __real_##name args; \
        const int e = errno; \
        pace_op_end(op); \
        errno = e; \
        return r; \
    }
PACE_DISK_CALL(int, fsync, (int fd), (fd))
PACE_DISK_CALL(ssize_t, pwrite, (int fd, const void *b, size_t n, off_t off), (fd, b, n, off))
PACE_DISK_CALL(ssize_t, pwritev, (int fd, const struct iovec *v, int n, off_t off), (fd, v, n, off))
PACE_DISK_CALL(ssize_t, pread, (int fd, void *b, size_t n, off_t off), (fd, b, n, off))
PACE_DISK_CALL(int, posix_fallocate, (int fd, off_t off, off_t len), (fd, off, len))
PACE_DISK_CALL(int, ftruncate, (int fd, off_t len), (fd, len))
PACE_DISK_CALL(int, renameat, (int fd, const char *from, int tfd, const char *to), (fd, from, tfd, to))
PACE_DISK_CALL(int, unlinkat, (int fd, const char *path, int flag), (fd, path, flag))
/* a sleep of the test's thread is as long by that clock; another thread's (a hook that holds the ingest thread) is what it was */
static void pace_usleep(unsigned us) {
    if (!g_pace_on || t_pace <= 0) {
        (void)usleep(us);
        return;
    }
    const int64_t end = pace_now() + (int64_t)us * 1000;
    for (int64_t left = (int64_t)us * 1000; left > 0; left = end - pace_now()) {
        pace_beat(PACE_IDLE_NS);
        (void)usleep(left > 50000000 ? 50000 : (unsigned)(left / 1000) + 1);
    }
    pace_beat(PACE_IDLE_NS);
}
#define usleep(us) pace_usleep((unsigned)(us))

/* The log of this binary (it wins over the weak one of test_syslog_quiet.c, and writes the lines to standard error when KARIDNS_TEST_SYSLOG=1, as that does): the lines that have a text in them are counted. */
static const char *_Atomic g_log_text;
static _Atomic int g_log_lines;
void syslog(int priority, const char *format, ...) {
    char line[2048];
    va_list ap;
    va_start(ap, format);
    vsnprintf(line, sizeof(line), format, ap);
    va_end(ap);
    const char *t = atomic_load(&g_log_text);
    if (t && strstr(line, t)) atomic_fetch_add(&g_log_lines, 1);
    const char *e = getenv("KARIDNS_TEST_SYSLOG");
    if (e && strcmp(e, "1") == 0) fprintf(stderr, "syslog<%d>: %s\n", priority, line);
}
static void log_count(const char *text) {
    atomic_store(&g_log_text, NULL);
    atomic_store(&g_log_lines, 0);
    atomic_store(&g_log_text, text);
}

/* ---------------------------------------------------------------- the loader's end of a stream */
typedef struct {
    int fd;
    kdb_framer_t fr;
    uint8_t body[KDB_MAX_BODY];
    uint8_t buf[65536];
    bool skip_cfg;                              /* the fetch stream: ch_next() passes the CONFIGs, which come before the requests */
} ch_t;

static void ch_init(ch_t *c, int fd, kdb_dir_t dir) {
    c->fd = fd;
    c->skip_cfg = false;
    kdb_framer_init(&c->fr, dir, c->body, sizeof(c->body));
}
static void ch_init_fetch(ch_t *c, int fd, kdb_dir_t dir) {
    ch_init(c, fd, dir);
    c->skip_cfg = true;
}

/* How long an answer that has to come is waited for.  The ingest thread answers a batch after the store made it durable, so the wait is as long as the disk is: measured on a disk that 4 writers
 * with fsync() kept 100 % busy, up to 61 s for one answer (1 writer or none: under 0.3 s), and every answer came and was right.  It was 5 s, and a full suite on a busy host failed. */
#define ANSWER_WAIT_MS 120000
#define CH_WINDOW_MS 10000                                             /* up to this a wait of ch_next() is one by the clock of the test (a window, or a wait for a request); beyond it is one for the disk */
static bool g_no_answer;                                               /* one that had to come did not come: the others are not waited for as long (a server that is broken fails in minutes, not in hours) */
static bool ch_next(ch_t *c, kdb_msg_t *m, int ms) {
    if (g_no_answer && ms > CH_WINDOW_MS) ms = CH_WINDOW_MS;
    for (;;) {
        kdb_frame_t fr;
        kdb_rc_t rc = kdb_framer_next(&c->fr, &fr);
        if (rc == KDB_OK) {
            char why[KDB_REASON_LEN];
            if (kdb_decode(&fr, KDB_VIEWS_ANY, m, why, sizeof(why)) != KDB_OK) return false;
            if (m->type == KDB_T_CONFIG && c->skip_cfg) continue;
            return true;
        }
        if (rc != KDB_MORE) return false;
        struct pollfd p = { c->fd, POLLIN, 0 };
        if (g_pace_on && ms <= CH_WINDOW_MS) {                             /* (so long by the clock of the test) */
            const int64_t end = pace_now() + (int64_t)ms * 1000000;
            int n;
            pace_beat(PACE_IDLE_NS);
            for (int64_t left = (int64_t)ms * 1000000; (n = poll(&p, 1, left > 50000000 ? 50 : left > 0 ? (int)((left + 999999) / 1000000) : 0)) == 0 && left > 0; left = end - pace_now()) pace_beat(PACE_IDLE_NS);
            if (n <= 0) return false;
        } else {
            pace_beat(PACE_ANSWER_NS);
            __atomic_store_n(&g_pace_wait, 1, __ATOMIC_RELEASE);
            const int n = poll(&p, 1, ms);
            __atomic_store_n(&g_pace_wait, 0, __ATOMIC_RELEASE);
            if (n <= 0) {
                g_no_answer = true;
                return false;
            }
            pace_beat(PACE_IDLE_NS);
        }
        ssize_t n = read(c->fd, c->buf, sizeof(c->buf));
        if (n <= 0) return false;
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

/* ---------------------------------------------------------------- zone data */
/* the zone images of the zones of this test: SOA, NS (g_zone_ns, else ns1.<zone>; g_zone_ns2: a second one), www A (the address changes with the serial, so that two versions of a zone differ) */
static const char *g_zone_ns;                                          /* the NS target of the zones that zone_img() makes (NULL: ns1.<zone>) */
static const char *g_zone_ns2;                                         /* a second NS target (NULL: none): the zone has five records */
static int g_zone_nA;                                                   /* so many more address records in it */
static zone_image_t *zone_img(const char *zone, uint32_t serial) { return zi_zone(zone, serial, g_zone_ns, g_zone_ns2, g_zone_nA); }

static uint16_t g_pview;                                                /* the view that send_zone(), p_changes() and kc_send_failed() speak of, and zrec() looks at (kv_view()) */
static const char *g_pvname = "default";
static void send_zone(int fd, kdb_enc_t *e, const char *zone, uint32_t serial, uint64_t req, int64_t sid) {
    zone_image_t *img = zone_img(zone, serial);
    zi_zone_msgs(e, g_pview, zone, sid, serial, img, req, NULL, NULL, 0, (int)serial);
    zone_image_free(img);
    ch_send(fd, e);
}

/* a zone whose declared serial is not the one of its SOA (the install refuses it: "the SOA serial is not the one ZONE_BEGIN declared") */
static void send_bad_zone(int fd, kdb_enc_t *e, const char *zone, uint32_t serial, uint64_t req, int64_t sid) {
    zone_image_t *img = zone_img(zone, serial);
    zi_zone_msgs(e, 0, zone, sid, serial + 1000, img, req, NULL, NULL, 0, (int)serial);
    zone_image_free(img);
    ch_send(fd, e);
}

/* a zone of nA address records (SOA, NS, www, nA x A): one image, in ZONE_IMAGE messages of 64 KiB */
static void send_big_zone(int fd, kdb_enc_t *e, const char *zone, uint32_t serial, int64_t sid, int nA) {
    zone_image_t *img = zi_zone(zone, serial, NULL, NULL, nA);
    uint8_t dig[KDB_DIGEST_LEN];
    memset(dig, (int)serial, sizeof(dig));
    zi_begin(e, 0, zone, sid, serial, (int)serial, 0, 0, NULL, NULL, img->n_rrs, img->total_size);
    ch_send(fd, e);
    for (size_t off = 0; off < img->total_size; off += 65536) {
        zi_chunks(e, (const uint8_t *)img + off, img->total_size - off < 65536 ? img->total_size - off : 65536, 0);
        ch_send(fd, e);
    }
    zi_end(e, img->n_rrs);
    ch_send(fd, e);
    zone_image_free(img);
}

static void batch_begin(int fd, kdb_enc_t *e, uint64_t id, int kind) {
    kdb_enc_begin(e, KDB_T_BATCH_BEGIN);
    kdb_enc_u64(e, 1, id); kdb_enc_u8(e, 2, (uint8_t)kind); kdb_enc_u64(e, 3, 0);
    kdb_enc_end(e);
    ch_send(fd, e);
}

/* the summary of a zone in a batch (the directory entry the loader sends after CONFIG dir_only: serial, SOA timers, no data) */
static void send_batch_summary(int fd, kdb_enc_t *e, const char *zone, uint32_t serial, int64_t sid) {
    uint8_t dig[KDB_DIGEST_LEN] = { 0 };
    kdb_enc_begin(e, KDB_T_ZONE_BEGIN);
    kdb_enc_u16(e, 1, 0); kdb_enc_name(e, 2, zone); kdb_enc_i64(e, 3, sid); kdb_enc_u8(e, 4, KDB_ZK_PRIMARY);
    kdb_enc_u32(e, 5, serial); kdb_enc_u32(e, 6, KDB_ZF_SUMMARY); kdb_enc_u64(e, 7, 0); kdb_enc_bytes(e, 8, dig, sizeof(dig));
    kdb_enc_u32(e, 12, 4444); kdb_enc_u32(e, 13, 555); kdb_enc_u32(e, 14, 66666);
    kdb_enc_end(e);
    kdb_enc_begin(e, KDB_T_ZONE_END);
    kdb_enc_u64(e, 1, 0);
    kdb_enc_end(e);
    ch_send(fd, e);
}

/* (round 3, EXTRA-1) a secondary (SLAVE) zone of a batch: no data, its masters in the settings */
static void send_secondary(int fd, kdb_enc_t *e, const char *zone, int64_t sid) {
    uint8_t dg[KDB_DIGEST_LEN];
    memset(dg, 0xCD, sizeof(dg));
    kdb_enc_begin(e, KDB_T_ZONE_BEGIN);
    kdb_enc_u16(e, 1, 0); kdb_enc_name(e, 2, zone); kdb_enc_i64(e, 3, sid); kdb_enc_u8(e, 4, KDB_ZK_SECONDARY);
    kdb_enc_u32(e, 5, 0); kdb_enc_u32(e, 6, 0); kdb_enc_u64(e, 7, 0); kdb_enc_bytes(e, 8, dg, sizeof(dg));
    kdb_enc_str(e, 9, "masters { 192.0.2.1; };");
    kdb_enc_end(e);
    ch_send(fd, e);
    kdb_enc_begin(e, KDB_T_ZONE_END);
    kdb_enc_u64(e, 1, 0);
    kdb_enc_end(e);
    ch_send(fd, e);
}

/* (round 3, EXTRA-1) what happens to the primary between the copy of its data and the commit of the secondary (db_ingest_test_handover_hook), the first time: 1: an UPDATE holds its writer lock
 * until the commit was put off (another thread: the commit cannot close the entry now); 2: an UPDATE published a new version, serial 6 */
static int g_ho_mode, g_ho_calls;
static uint64_t g_ho_busy0;                                            /* db_ingest_test_handover_busy before the batch */
static _Atomic int g_ho_held;
static pthread_t g_ho_th;
static void *ho_hold_thread(void *p) {
    zone_db_entry_t *oe = p;
    pthread_mutex_lock(&oe->writer_lock);
    atomic_store(&g_ho_held, 1);
    for (int i = 0; i < 30000 && atomic_load(&db_ingest_test_handover_busy) == g_ho_busy0; i++) usleep(1000);      /* (until the commit met the lock and was put off) */
    pthread_mutex_unlock(&oe->writer_lock);
    return NULL;
}
/* the entry is closed to UPDATEs (evicted: written under its writer lock, read under it) */
static bool entry_closed(zone_db_entry_t *oe) {
    pthread_mutex_lock(&oe->writer_lock);
    const bool c = oe->evicted;
    pthread_mutex_unlock(&oe->writer_lock);
    return c;
}
static void ho_hook(zone_db_entry_t *old) {
    if (g_ho_calls++ != 0) return;
    if (g_ho_mode == 1) {
        if (pthread_create(&g_ho_th, NULL, ho_hold_thread, old) != 0) return;
        for (int i = 0; i < 5000 && !atomic_load(&g_ho_held); i++) usleep(200);
    } else {
        zone_image_t *img = zone_img(old->domain, 6);
        zone_version_t *nv = img ? zone_version_new_ext(img, dns_alloc_size(img, img->total_size), NULL, NULL) : NULL;
        if (!nv) {
            free(img);
            return;
        }
        pthread_mutex_lock(&old->writer_lock);
        atomic_store(&old->serial, 6);
        zone_install_version(old, nv, atomic_load(&old->rcu.active), false);
        pthread_mutex_unlock(&old->writer_lock);
    }
}

/* BATCH_END and the answers up to BATCH_RESULT */
static void batch_end(int fd, kdb_enc_t *e, ch_t *mainc, uint64_t id, uint32_t nz, uint32_t ndel) {
    kdb_msg_t m;
    kdb_enc_begin(e, KDB_T_BATCH_END);
    kdb_enc_u64(e, 1, id); kdb_enc_u32(e, 2, nz); kdb_enc_u32(e, 3, 0); kdb_enc_u32(e, 4, ndel);
    kdb_enc_end(e);
    ch_send(fd, e);
    while (ch_next(mainc, &m, ANSWER_WAIT_MS) && m.type != KDB_T_BATCH_RESULT) {}
    CHECK(m.type == KDB_T_BATCH_RESULT);
}

/* ---------------------------------------------------------------- the worker's side */
/* the next key for `zone`: the keys of other zones are skipped.  A wake of an earlier request can arrive late (the ingest thread answers a fetch request of an attach that fell
 * back after the store thread's own retry key was read: a request for a zone that is not there is woken "failed" by the ingest thread some time after the attach thread's
 * "retry"), and a loaded host makes the gap long.  Such a key belongs to another zone or to an earlier request, never to the one that is being waited for. */
static bool wake_for(const char *zone, park_key_t *k, int ms) {
    int64_t end = 0;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    end = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000 + ms;
    for (;;) {
        if (park_wake_pop(park_wake_ring(0), k)) {
            if (park_key_is(k, "default", zone)) return true;
            continue;
        }
        clock_gettime(CLOCK_MONOTONIC, &ts);
        if ((int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000 >= end) return false;
        usleep(1000);
    }
}

/* is the lookup of the name remembered as shed (the table of the shed names) at this moment? */
static int run_part(const char *cmd);
static int64_t mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
static bool shed_held_now(const char *name) {
    return park_shed_held(park_lookup_claim_key("default", name), mono_ms());
}

/* the counters of the lookups (store.lookup.*) */
static store_lookup_t lk_stats(void) {
    store_lookup_t k;
    (void)db_ingest_lookup_stats(&k);
    return k;
}
/* the places of fetch-concurrency in use: a lookup holds one from its request to the end of its answer (or of the fetch of the zone that came with it) */
static bool places_are(uint32_t n, int ms) {
    for (int i = 0; i < ms / 5 && park_places_used() != n; i++) usleep(5000);
    return park_places_used() == n;
}

/* ... and the counters of the lookups with them (pending -1: not looked at): the ingest thread sets the one after the other, so that all are waited for together */
static bool lk_are(uint32_t places, uint64_t in_flight, int64_t pending, int ms) {
    for (int i = 0;; i++) {
        const store_lookup_t k = lk_stats();
        if (park_places_used() == places && k.in_flight == in_flight && (pending < 0 || k.pending == (uint64_t)pending)) return true;
        if (i >= ms / 5) {
            printf("  places %u (want %u), lookups out %llu (want %llu), pending %llu (want %lld)\n", (unsigned)park_places_used(), (unsigned)places, (unsigned long long)k.in_flight, (unsigned long long)in_flight,
                   (unsigned long long)k.pending, (long long)pending);
            return false;
        }
        usleep(5000);
    }
}

/* lq_expire() (ingest thread) counts and sheds each queue entry whose time is up, waking its queries, and sets the pending count after the last one
 * (lookup_note()): after the last wake the counts are read through a wait, not once (CI flake row 97: pending was still 1 at the check of phase 7) */
static bool lk_settled(uint64_t expired, int ms) {
    for (int i = 0; i < ms / 5 && !(lk_stats().expired == expired && lk_stats().pending == 0); i++) usleep(5000);
    return lk_stats().expired == expired && lk_stats().pending == 0;
}

/* the claim mark goes after the wake (lookup_shed(), lookup_drop(): wake, then park_claim_clear()), on the ingest thread: wait for it, do not read it once right after the wake */
static bool claim_gone(uint64_t key, int ms) {
    for (int i = 0; i < ms / 5 && park_claim_held(key); i++) usleep(5000);
    return !park_claim_held(key);
}

static void drain_wakes(void) {
    park_key_t kk;
    while (park_wake_pop(park_wake_ring(0), &kk)) {}
    (void)park_wake_take_overflow(park_wake_ring(0));
}

static size_t build_q(uint8_t *b, uint16_t id, const char *name, uint16_t qtype) {
    memset(b, 0, 12);
    b[0] = (uint8_t)(id >> 8); b[1] = (uint8_t)id;
    b[2] = 0x01;
    b[5] = 1;
    size_t o = 12;
    while (*name) {
        const char *dot = strchr(name, '.');
        size_t l = dot ? (size_t)(dot - name) : strlen(name);
        b[o++] = (uint8_t)l;
        memcpy(b + o, name, l);
        o += l;
        name += l + (dot ? 1 : 0);
    }
    b[o++] = 0;
    b[o++] = (uint8_t)(qtype >> 8); b[o++] = (uint8_t)qtype; b[o++] = 0; b[o++] = 1;
    return o;
}

static void no_bg_fetch(const char *view, const char *zone) { (void)view; (void)zone; }
static worker_ctx_t g_wctx;
static compress_ctx_t g_cc;

/* the answer to one question, as the engine builds it (a worker in its read section) */
static int ask_engine(worker_ctx_t *wc, compress_ctx_t *cc, const char *name, uint16_t qtype, uint8_t *out) {
    uint8_t qb[512];
    size_t ql = build_q(qb, 0x5151, name, qtype);
    (void)wc;
    rcu_aux_read_lock();                                                    /* (a thread that is not a worker: the writers and the reclaim thread see its read section) */
    zone_db_snapshot_t *sn = acquire_zone_snapshot();
    memset(cc, 0, sizeof(*cc));
    int rl = process_dns_query_cap(qb, ql, out, 1232, 0, name, qtype, "127.0.0.1", cc, false, NULL, sn);
    rcu_aux_read_unlock();
    return rl;
}

typedef struct { uint8_t b[1232]; int len; } ans_t;
static const char *g_qn[] = { "", "ns1.", "www.", "nx.", "x.www." };         /* prefixes: the apex, an NS target (no A: glue absent), an A, a name that is not there, below a leaf */
static const uint16_t g_qt[] = { 6, 2, 1, 1, 1 };
#define NQ 5
static void answers_of(const char *zone, ans_t a[NQ + 2]) {
    char nm[300];
    for (int i = 0; i < NQ; i++) {
        snprintf(nm, sizeof(nm), "%s%s", g_qn[i], zone);
        a[i].len = ask_engine(&g_wctx, &g_cc, nm, g_qt[i], a[i].b);
    }
    snprintf(nm, sizeof(nm), "%s", zone);
    a[NQ].len = ask_engine(&g_wctx, &g_cc, nm, 2, a[NQ].b);
    a[NQ + 1].len = ask_engine(&g_wctx, &g_cc, nm, 255, a[NQ + 1].b);
}
static bool same_answers(const ans_t *x, const ans_t *y) {
    for (int i = 0; i < NQ + 2; i++)
        if (x[i].len != y[i].len || x[i].len <= 0 || memcmp(x[i].b, y[i].b, (size_t)x[i].len) != 0) return false;
    return true;
}

/* wait until the bytes of the zones that were taken out of memory are given back.  The retire stack is processed here, as the control thread does it in the server: nobody else does in this test, and
 * the wait was whatever came by (25 ms for every call, 135 s in a run). */
static void wait_retired(void) {
    for (int i = 0; i < 5000; i++) {
        zone_retire_process(true);
        dbreg_sold_reap();
        if (dbreg_evict_inflight() == 0) break;
        usleep(1000);
    }
}

/* The phases of this test run as processes of their own and end with _exit() (a child must not run the destructors of the parent's state).  A coverage build writes its counters at exit(): this
 * writes them first, so that what a phase reaches is counted (the symbols are there in a coverage build only: the instrumentation of `make coverage`, and gcov's). */
extern int __llvm_profile_write_file(void) __attribute__((weak));
extern void __gcov_dump(void) __attribute__((weak));
__attribute__((noreturn)) static void test_exit(int rc) {
    if (g_pace_on) printf("  (the machine ran without the ingest thread for %lld ms at the longest)\n", (long long)(__atomic_load_n(&g_pace_ing_ns, __ATOMIC_RELAXED) / 1000000));
    fflush(stdout);
    if (__llvm_profile_write_file) (void)__llvm_profile_write_file();
    if (__gcov_dump) __gcov_dump();
    _exit(rc);
}

/* the end of a phase whose changes of the registry are published by any thread: what waits is published here, and the reclaim thread that this starts, or an earlier one, is joined and not left to the exit */
static void gc_end(void) {
    snapshot_apply_db_delta();
    gc_snapshot_wait_idle();
}

/* the image of a version that a test made from a record of the store: given back with the version */
static void timg_free(void *p) {
    struct { store_t *st; store_img_t img; } *t = p;
    store_img_release(t->st, &t->img);
    free(t);
}

/* take the zone out of memory and wait until the registry's reference of its entry is gone (the garbage of the next delta is freed) */
/* versions_live once nothing more is retired: a version freed by an earlier step can leave after dbreg_evict_inflight() is 0 (its image is released at a later pass of the retire stack), so a
 * number read right after it may still fall; read it when three passes in a row leave it unchanged */
static uint64_t settled_versions(void) {
    db_store_counters_t c;
    uint64_t prev = UINT64_MAX;
    for (int i = 0, same = 0; i < 1000; i++) {
        dbreg_sold_reap();                                               /* (as the control thread's tick: a primary that was replaced waits there until its queries are gone, then its version is retired) */
        zone_retire_process(true);
        db_store_counters(&c);
        if (c.versions_live == prev) {
            if (++same >= 3) break;
        } else {
            same = 0;
            prev = c.versions_live;
        }
        usleep(2000);
    }
    return c.versions_live;
}
/* versions_live once it is at most WANT, at most 5 s: for the checks that a version was given back (none leaked).  settled_versions() stops at 6 ms
 * of no change, which a retire of a loaded ASan run can come after (CI 15.1 asan, PR #314 run 46098409945: W5b's settled_versions() == vl0 failed); at most, not equal:
 * the number taken before (with settled_versions() too) can still hold a version an earlier step frees later */
static uint64_t versions_at_most(uint64_t want) {
    uint64_t v = settled_versions();
    for (int i = 0; i < 1000 && v > want; i++) {
        usleep(5000);
        dbreg_sold_reap();
        zone_retire_process(true);
        db_store_counters_t c;
        db_store_counters(&c);
        v = c.versions_live;
    }
    if (v > want) printf("    versions_live %llu, want at most %llu\n", (unsigned long long)v, (unsigned long long)want);
    return v;
}

/* what the control thread does at its tick: it takes the request for the NOTIFYs of a zone in memory that changed (until then the zone does not leave memory); was there one? */
static bool notify_tick(const char *zone) {
    zone_db_entry_t *const e = dbreg_pin_entry("default", zone);
    const bool was = e && atomic_exchange(&e->notify_now, false);
    if (e) xfr_entry_release(e);
    return was;
}
/* ... and the zones that wait in the ring */
static void notify_ring_empty(void) {
    char v[KARIDNS_VIEW_NAME_MAX], z[256];
    while (dbreg_notify_pop(v, sizeof(v), z, sizeof(z))) {}
}
static bool evict_zone(const char *zone) {
    const char *why = NULL;
    for (int i = 0; i < 10000; i++) {                                    /* (the thread that attached the zone, or a reader, holds its entry for a moment after it is in memory: it is let go; a pin stays) */
        zone_retire_process(true);                                       /* (the control thread does it at every turn: a version that was replaced holds the entry until then) */
        if ((why = dbreg_test_evict_why("default", zone)) == NULL) {
            wait_retired();
            return true;
        }
        if (strstr(why, "pinned") || strstr(why, "no such zone")) return false;
        if (strstr(why, "NOTIFY")) {
            (void)notify_tick(zone);
            notify_ring_empty();
            continue;
        }
        usleep(1000);
    }
    printf("  %s stays in memory: %s\n", zone, why);
    return false;
}

static uint64_t resident_bytes(void) {
    zone_bytes_t zb;
    zone_bytes_get(ZBYTES_DB, &zb);
    return zb.resident;
}

static bool zref_of(const char *zone, zref_t *z);
/* the request a worker makes for a stored zone that is not in memory (dns_server_core.c park_ask()): the zone's id in the store, one claim for the zone */
static bool attach_request(const char *zone) {
    zref_t z;
    if (!zref_of(zone, &z) || z.zid == ZREF_NOZID || z.sview < 0) return park_attach_request_any("default", zone);       /* (the lookup does not know the zone, or could not read its cell: the request goes by name) */
    if (park_att_claim((uint16_t)z.sview, z.zid, 0) == 0) return true;      /* (the request of the claim is in a ring already) */
    if (!park_attach_zid(0, (uint16_t)z.sview, z.zid)) return false;
    park_att_requested((uint16_t)z.sview, z.zid);
    return true;
}

/* an attach as the worker asks for it: true when it woke the worker with the zone, false when the key says retry or failed */
static int attach_by_worker(const char *zone, park_key_t *k) {
    drain_wakes();
    if (!attach_request(zone)) return -1;
    if (!wake_for(zone, k, 5000)) return -2;
    return (k->failed || k->retry) ? 0 : 1;
}

static int g_hook_calls;
static bool g_hook_locked;
static void under_lock_hook(void *arg) {
    (void)arg;
    g_hook_calls++;
    if (pthread_mutex_trylock(&g_zone_db_rebuild_lock) == 0) {            /* (it must be held by this thread: a mutex that is not recursive is busy) */
        pthread_mutex_unlock(&g_zone_db_rebuild_lock);
        g_hook_locked = false;
    }
}

/* damage one byte of the record of a zone in the segment files of the store (a plain write through another descriptor) */
static bool damage_record(const char *dir, const char *zone) {
    for (int n = 1; n <= 4; n++) {
        char p[512];
        snprintf(p, sizeof(p), "%s/seg.%d", dir, n);
        int fd = open(p, O_RDWR);
        if (fd < 0) continue;
        struct stat st;
        if (fstat(fd, &st) != 0 || st.st_size <= 0) { close(fd); continue; }
        char *buf = malloc((size_t)st.st_size);
        if (!buf || pread(fd, buf, (size_t)st.st_size, 0) != st.st_size) { free(buf); close(fd); continue; }
        char pat[300];
        snprintf(pat, sizeof(pat), "www.%s", zone);
        size_t pl = strlen(pat);
        for (off_t i = 0; i + (off_t)pl < st.st_size; i++) {
            if (memcmp(buf + i, pat, pl) == 0) {
                char c = buf[i + 2] ^ 0x20;
                bool ok = pwrite(fd, &c, 1, i + 2) == 1;
                free(buf);
                close(fd);
                return ok;
            }
        }
        free(buf);
        close(fd);
    }
    return false;
}

/* ---------------------------------------------------------------- a reader of a zone that comes and goes */
static _Atomic bool g_rd_stop;
static _Atomic uint64_t g_rd_ok, g_rd_gone, g_rd_bad, g_rd_refused;      /* (refused: those of g_rd_gone that got a message) */
static _Atomic int g_rd_pause_us;                          /* a reader that waits between its questions (0: none) */
static void *reader_thread(void *arg) {
    const char *name = arg;
    static _Thread_local worker_ctx_t wc;                                    /* (one for each reader: they are not shared) */
    static _Thread_local compress_ctx_t cc;
    memset(&wc, 0, sizeof(wc));
    uint8_t out[1232];
    while (!atomic_load(&g_rd_stop)) {
        const int pause_us = atomic_load(&g_rd_pause_us);
        if (pause_us) usleep((useconds_t)pause_us);
        int rl = ask_engine(&wc, &cc, name, 1, out);
        if (rl > 12 && (out[3] & 0x0F) == 0 && ((out[6] << 8) | out[7]) == 1) {
            /* the A record of www: 192.0.2.8x somewhere in the message */
            bool found = false;
            for (int i = 12; i + 4 <= rl; i++)
                if (out[i] == 192 && out[i + 1] == 0 && out[i + 2] == 2 && out[i + 3] >= 80 && out[i + 3] <= 83) found = true;
            if (found) atomic_fetch_add(&g_rd_ok, 1);
            else atomic_fetch_add(&g_rd_bad, 1);
        } else if (rl > 12 || rl == DNS_NR_DROP) {
            if (rl > 12) atomic_fetch_add(&g_rd_refused, 1);
            atomic_fetch_add(&g_rd_gone, 1);                      /* (not answered (0.7 first-fill latency: DNS_NR_DROP), or refused: the zone was out of memory) */
        } else {
            atomic_fetch_add(&g_rd_bad, 1);
        }
    }
    return NULL;
}

/* the lookup of the directory as a worker makes it for `zone` (a name in the view "default"); true: the directory has the zone (in memory or in the store) */
static bool zref_of(const char *zone, zref_t *z) {
    rcu_aux_read_lock();
    zone_db_snapshot_t *s = acquire_zone_snapshot();
    bool r = zref_find_exact(snapshot_find_view(s, "default"), zone, z);
    rcu_aux_read_unlock();
    return r;
}
static bool in_memory(const char *zone) {
    zref_t z;
    return zref_of(zone, &z) && z.entry != NULL;
}
/* (round 3 review, Low 1) an element of the store that a new element of the heap directory replaced (dbreg_commit_x()) waits in the attach table, out of the registry (DELETED), until the delta.
 * true: the attach table has no element for zid (it went, or the delta came) or that one; *waits: it is there.  Read in a section: the ingest thread's delta may retire it meanwhile. */
static bool sold_waits(uint32_t zid, const zdir_elem_t *old, bool *waits) {
    rcu_aux_read_lock();
    const zdir_elem_t *ae = dbdir()->attach_get(zid);
    *waits = ae != NULL;
    const bool ok = !ae || (ae == old && (ae->flags & ZDIR_F_DELETED));
    rcu_aux_read_unlock();
    return ok;
}
/* the zone is in the store and not in memory: the lookup says so, and no registry element is kept for it */
static bool stored_only(const char *zone) {
    zref_t z;
    return zref_of(zone, &z) && z.entry == NULL && z.el == NULL && z.zid != ZREF_NOZID && z.zstate == ZREF_ST_ABSENT && dbreg_lookup_entry("default", zone) == NULL;
}

/* the name is served by a catalog member / a catalog's list of that one member (rebuild_zone_db_snapshot() takes it) */
static bool member_served(const char *zone) {
    rcu_aux_read_lock();
    const zone_db_entry_t *e = zdir_entry(zdir_find_exact(snapshot_find_view(acquire_zone_snapshot(), "default"), zone));
    const bool r = e && e->is_catalog_member;
    rcu_aux_read_unlock();
    return r;
}
static catalog_member_id_t *one_member(const char *zone) {
    catalog_member_id_t *m = calloc(1, sizeof(*m));
    CHECK(m != NULL);
    snprintf(m->unique_id, sizeof(m->unique_id), "u1");
    snprintf(m->domain, sizeof(m->domain), "%s", zone);
    return m;
}

/* the calls of the name index that a lookup makes (the depth skip of design 2.2): ops that count and pass on */
static _Atomic uint64_t g_find_calls;
static dbdir_ops_t g_spy_ops;
static const dbdir_ops_t *g_real_ops;
/* a put of the store that fails as on a full disk */
static _Atomic int g_failing_puts;
static int failing_put(const char *view, const char *zone, zone_db_entry_t *entry, int64_t source_id, uint32_t serial, const uint8_t digest[32], uint32_t settings, uint32_t *zid) {
    (void)view; (void)zone; (void)entry; (void)source_id; (void)serial; (void)digest; (void)settings; (void)zid;
    atomic_fetch_add(&g_failing_puts, 1);
    return -ENOSPC;
}
static bool counting_find(int sid, const char *fname, size_t len, zref_t *out) {
    atomic_fetch_add(&g_find_calls, 1);
    return g_real_ops->find(sid, fname, len, out);
}

/* a reader that is stopped between the two probes of a lookup (the heap directory's index, then the store): ops whose find() holds the thread that asked for it at its first question for g_gate_name */
extern _Atomic size_t g_dbreg_test_sold_rebuilt;        /* (dns_snapshot_rcu.c, unit-test builds) */
int obspage_select(zone_db_snapshot_t *snap, const char *pattern, const char *cursor, size_t limit, const zone_db_entry_t ***out, size_t *n_out, char *cursor_out, size_t cursor_cap);   /* (dns_control.c, unit-test builds) */
static const char *g_gate_name;
static _Thread_local bool t_gate;
static _Atomic bool g_gate_in, g_gate_open;
static bool gate_find(int sid, const char *fname, size_t len, zref_t *out) {
    if (t_gate && len == strlen(g_gate_name) && strncmp(fname, g_gate_name, len) == 0) {
        t_gate = false;
        atomic_store(&g_gate_in, true);
        for (int i = 0; i < 60000 && !atomic_load(&g_gate_open); i++) usleep(1000);
    }
    return g_real_ops->find(sid, fname, len, out);
}
typedef struct { const char *qname; int rl, rcode, ancount; } gate_ask_t;
static void *gate_reader_thread(void *arg) {
    gate_ask_t *q = arg;
    static _Thread_local worker_ctx_t wc;
    static _Thread_local compress_ctx_t cc;
    uint8_t out[1232];
    memset(&wc, 0, sizeof(wc));
    t_gate = true;
    q->rl = ask_engine(&wc, &cc, q->qname, 1, out);
    q->rcode = q->rl > 12 ? (out[3] & 0x0F) : -1;
    q->ancount = q->rl > 12 ? ((out[6] << 8) | out[7]) : -1;
    return NULL;
}

static uint64_t find_calls_for(view_snapshot_t *v, const char *qname, zref_t *z) {
    uint64_t before = atomic_load(&g_find_calls);
    rcu_aux_read_lock();
    (void)zref_find_suffix(v, qname, z);
    rcu_aux_read_unlock();
    return atomic_load(&g_find_calls) - before;
}

/* a reader that looks up zones at random while the table of attached zones grows and shrinks (TSan, ASan) */
static _Atomic uint64_t g_gr_found, g_gr_bad;
static void *grow_reader_thread(void *arg) {
    int nz = (int)(uintptr_t)arg;
    unsigned seed = 12345;
    while (!atomic_load(&g_rd_stop)) {
        char nm[64];
        int i = (int)(rand_r(&seed) % (unsigned)nz);
        snprintf(nm, sizeof(nm), "g%d.grow.test.", i);
        zref_t z;
        rcu_aux_read_lock();
        zone_db_snapshot_t *s = acquire_zone_snapshot();
        bool f = zref_find_exact(snapshot_find_view(s, "default"), nm, &z);
        if (f && z.entry) {
            if (!domain_names_match_ci(z.entry->domain, nm) || z.zid == ZREF_NOZID || z.el == NULL) atomic_fetch_add(&g_gr_bad, 1);
            else atomic_fetch_add(&g_gr_found, 1);
        } else if (f && !(z.zid != ZREF_NOZID && !z.entry)) {
            atomic_fetch_add(&g_gr_bad, 1);
        }
        rcu_aux_read_unlock();
    }
    return NULL;
}


/* ---- helpers of the review-fix cases (run_mode): the hooks that record what the control thread asks for in the background, the walk of the attach table, a thread that asks the registry for a record ---- */
static int g_nsa_n, g_nsf_n;
static char g_nsa_zone[256], g_nsf_zone[256];
static void rec_bg_attach(const char *view, const char *zone) {
    (void)view;
    g_nsa_n++;
    snprintf(g_nsa_zone, sizeof(g_nsa_zone), "%s", zone);
}
static void rec_bg_fetch(const char *view, const char *zone) {
    (void)view;
    g_nsf_n++;
    snprintf(g_nsf_zone, sizeof(g_nsf_zone), "%s", zone);
}

typedef struct { int *seen; int nseen; uint32_t base; int calls; bool grown; bool grew; zdir_elem_t **grow; int ngrow; } walk_ud_t;
static walk_ud_t g_walk_ud;
static bool walk_fn(zdir_elem_t *el, void *ud) {
    walk_ud_t *w = ud;
    if (el->zid >= w->base && el->zid < w->base + (uint32_t)w->nseen) w->seen[el->zid - w->base]++;
    return true;
}
static void walk_reset(void *ud) { (void)ud; }
static void walk_grow_hook(void) {                                       /* (after the 150th element of the walk: zones come and go until the table is made again: it was made big for thousands of zones, few are left, so the new one is small and the position of the walk is beyond its end) */
    if (++g_walk_ud.calls == 150 && !g_walk_ud.grown) {
        g_walk_ud.grown = true;
        const uint64_t id0 = dbdir()->attach_tab_id();
        for (int i = 0; i < g_walk_ud.ngrow && dbdir()->attach_tab_id() == id0; i++) {
            (void)dbdir()->attach_put(g_walk_ud.grow[i]);
            dbdir()->attach_remove(g_walk_ud.grow[i]);                   /* (a tombstone: the table fills up with them until it is made again) */
        }
        g_walk_ud.grew = dbdir()->attach_tab_id() != id0;
    }
}


zone_db_entry_t *glue_shared_entry(view_snapshot_t *view, const view_snapshot_t *owner, const char *domain);      /* (dns_snapshot_rcu.c) */
bool notify_zone_by_name(const char *view, const char *zone);             /* (dns_control.c: the control thread's NOTIFY of a zone by name) */
extern int g_notify_ipc[2];                                                  /* (dns_server_core.c: where the NOTIFY messages go to the Frontend; a test reads them) */
extern int g_notify_test_fail;                                               /* (dns_notify.c: the next this many NOTIFY messages cannot be made) */

/* the NOTIFY messages that the control thread put on the NOTIFY pair since the last call: the last octet of each IPv4 destination (192.0.2.x) in last[], at most max; returns how many there were */
static int nt_take(int *last, int max) {
    int n = 0;
    for (;;) {
        _Alignas(8) uint8_t buf[2048];
        ssize_t k = recv(g_notify_ipc[0], buf, sizeof(buf), MSG_DONTWAIT);
        if (k <= 0) break;
        const udp_ipc_t *m = (const udp_ipc_t *)buf;
        if (n < max) last[n] = m->client_addr.ss_family == AF_INET ? (int)(ntohl(m->client_addr.sin.sin_addr.s_addr) & 0xFF) : -1;
        n++;
    }
    return n;
}

#if defined(__SANITIZE_THREAD__)
#define UNDER_TSAN_TEST 1
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer)
#define UNDER_TSAN_TEST 1
#endif
#endif
#ifndef UNDER_TSAN_TEST
#define UNDER_TSAN_TEST 0
#endif

/* a store thread that is held before it registers a staged zone (W5b) */
static _Atomic bool g_adopt_hold;
static _Atomic int g_bh_arm;
static void batch_stale_hook(dbdir_rec_t *r) {
    if (atomic_exchange(&g_bh_arm, 0)) {
        r->seq += 2;                                                             /* (as if a version came after the record was read) */
        r->serial += 1;
    }
}
static void adopt_hold_hook(void) {
    for (int t = 0; t < 5000 && atomic_load(&g_adopt_hold); t++) usleep(1000);
}

/* 0.7 fix 7: a thread that attaches the zones as the worker does, as fast as they leave memory */
static _Atomic bool g_wa_stop;
static _Atomic uint64_t g_wa_done;
struct wa_arg { const dbdir_ops_t *ops; char (*names)[24]; };
static bool dbreg_test_evict_default(const char *zone) {
    const char *const why = dbreg_test_evict_why("default", zone);
    if (!why || !strstr(why, "NOTIFY")) return why == NULL;
    (void)notify_tick(zone);
    notify_ring_empty();
    return dbreg_test_evict("default", zone);
}
/* The pages of a record that was just written are in the page cache only in part (a page that the writer has not filled is partly valid, and mincore() does not call it resident: the first touch
 * would read the rest from the disk).  A read of the image through the mapping makes them whole, as the first query of a zone does, and the worker's attach then finds the image resident. */
static void warm_zone(const char *zone) {
    zref_t zr;
    store_t *st = db_store_handle();
    const bool was = store_reader_record(true);                   /* (flake 103: as a store thread's walk, the pages read are noted in the residency bitmap the worker's lookup reads) */
    if (zref_of(zone, &zr) && zr.zid != ZREF_NOZID && st) {
        store_img_t im;
        store_read_lock();
        if (store_image_read(st, zr.zid, &im) == 0) {
            volatile uint8_t sink = 0;
            for (size_t i = 0; i < im.len; i += 64) sink ^= ((const uint8_t *)im.data)[i];
            (void)sink;
            store_img_release(st, &im);
        }
        store_read_unlock();
    }
    (void)store_reader_record(was);
}
static void *wa_thread(void *p) {
    struct wa_arg *a = p;
    int i = 0;
    while (!atomic_load(&g_wa_stop)) {
        rcu_aux_read_lock();
        zone_db_snapshot_t *sn = acquire_zone_snapshot();
        view_snapshot_t *vs = snapshot_find_view(sn, "default");
        zref_t z;
        if (vs && zref_find_exact(vs, a->names[i % 6], &z) && !z.el && z.zid != ZREF_NOZID && z.zstate == ZREF_ST_ABSENT && a->ops->worker_attach(vs, &z, 0)) atomic_fetch_add(&g_wa_done, 1);
        rcu_aux_read_unlock();
        i++;
        if ((i & 63) == 0) usleep(100);
    }
    return NULL;
}

/* ---------------------------------------------------------------- 0.7 fix 7: queries through udp_one() (the worker's attach is part of what a worker does with a query) */
void udp_one(udp_pass_t *w, udp_ipc_t *ipc_msg, uint8_t *req_buf, ssize_t payload_received);
void park_service(udp_pass_t *w, int kq);
typedef struct {
    udp_pass_t w;
    park_table_t table;
    worker_ctx_t wctx;
    compress_ctx_t cc;
    int sk[2];
    int tag;
} wk_t;

static void wk_init(wk_t *k) {
    memset(k, 0, sizeof(*k));
    CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, k->sk) == 0);
    int buf = 1 << 20;
    setsockopt(k->sk[0], SOL_SOCKET, SO_SNDBUF, &buf, sizeof(buf));
    setsockopt(k->sk[1], SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf));
    fcntl(k->sk[1], F_SETFL, fcntl(k->sk[1], F_GETFL, 0) | O_NONBLOCK);
    CHECK(park_init(&k->table, 64));
    k->w.ctx = &k->wctx;
    k->w.batch = &k->wctx.batch;
    k->w.cc = &k->cc;
    k->w.active_fd = k->sk[0];
    k->w.park = &k->table;
    k->w.worker_idx = 0;
    k->w.park_timeout_ms = 5000;
}

static void wk_free(wk_t *k) {
    park_free(&k->table);
    close(k->sk[0]);
    close(k->sk[1]);
}

/* one query as the worker's UDP loop gets it; returns what udp_one() left: the answers in the batch (n_tx), the table (nwait) */
static void wk_send(wk_t *k, const char *name, uint16_t qtype) {
    udp_batch_ctx_t *b = &k->wctx.batch;
    uint8_t *rx = b->rx_buffers[0];
    size_t ql = build_q(rx + sizeof(udp_ipc_t), (uint16_t)(0x4000 + k->tag++), name, qtype);
    udp_ipc_t *ipc = (udp_ipc_t *)rx;
    memset(ipc, 0, sizeof(*ipc));
    ipc->sock_fd_idx = 7;
    ipc->addr_len = sizeof(struct sockaddr_in);
    ipc->payload_len = (uint16_t)ql;
    ipc->client_addr.sin.sin_family = AF_INET;
    ipc->client_addr.sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ipc->client_addr.sin.sin_port = htons(40000);
#if defined(__FreeBSD__) || defined(__APPLE__)
    ipc->client_addr.sin.sin_len = sizeof(struct sockaddr_in);
#endif
    k->w.n_tx = 0;
    rcu_aux_read_lock();                                          /* (this thread is not one of the registered workers: the writers wait for it as an auxiliary reader) */
    udp_one(&k->w, ipc, rx + sizeof(udp_ipc_t), (ssize_t)ql);
    rcu_aux_read_unlock();
}

/* the answer the worker sent (what the batch holds is sent first): the DNS message, its length; -1: nothing */
static int wk_get(wk_t *k, uint8_t *out) {
    udp_batch_ctx_t *b = &k->wctx.batch;
    for (int i = 0; i < k->w.n_tx; i++) send(k->sk[0], b->tx_buffers[i], b->tx_iov[i].iov_len, 0);
    k->w.n_tx = 0;
    uint8_t buf[UDP_IPC_BUFFER_SIZE];
    ssize_t n = recv(k->sk[1], buf, sizeof(buf), 0);
    if (n <= (ssize_t)sizeof(udp_ipc_t)) return -1;
    memcpy(out, buf + sizeof(udp_ipc_t), (size_t)n - sizeof(udp_ipc_t));
    return (int)(n - sizeof(udp_ipc_t));
}

/* a query that was parked: the store thread wakes the worker, the worker answers (up to ms) */
static bool wk_wait_answer(wk_t *k, uint8_t *out, int *len, int ms) {
    for (int t = 0; t < ms / 2; t++) {
        rcu_aux_read_lock();
        park_service(&k->w, -1);
        rcu_aux_read_unlock();
        *len = wk_get(k, out);
        if (*len > 0) return true;
        usleep(2000);
    }
    return false;
}

/* an entry of the zone made from its record in the store, with the serial given (NULL: no record, no memory) */
static zone_db_entry_t *entry_from_store(store_t *st, const char *zone, uint32_t serial) {
    typedef struct { store_t *st; store_img_t img; } timg_t;
    dbdir_rec_t rr;
    if (!dbdir()->rec_get("default", zone, &rr) || rr.state != STORE_STATE_STORED) return NULL;
    timg_t *ti = calloc(1, sizeof(*ti));
    if (!ti) return NULL;
    ti->st = st;
    store_read_lock();
    const int r = store_image_read(st, rr.zid, &ti->img);
    store_read_unlock();
    if (r != 0) { free(ti); return NULL; }
    zone_db_entry_t *ne = db_ingest_new_entry("default", zone, NULL);
    zone_version_t *nv = ne ? zone_version_new_ext((zone_image_t *)(uintptr_t)ti->img.data, ti->img.len, timg_free, ti) : NULL;
    if (!nv) {
        if (ne) free_zone_db_entry(ne);
        timg_free(ti);
        return NULL;
    }
    atomic_store_explicit(&ne->serial, serial, memory_order_relaxed);
    zone_install_version(ne, nv, NULL, false);
    return ne;
}

/* (round 3, rcu-log#2) the windows of dbreg_commit() between the store path's -2 and the registry lock: an attach makes the zone resident each time, and the second put of the store detaches it
 * first, so that the one retry of the store path meets a resident element of the store again */
static store_t *g_m2_st;
static int g_m2_hooks, g_m2_attached, g_m2_puts, g_m2_detached;
static void m2_hook(const char *view, const char *name) {
    (void)view;
    g_m2_hooks++;
    dbdir_rec_t rec;
    zone_db_entry_t *ent = entry_from_store(g_m2_st, name, 0);
    if (ent && g_real_ops->rec_get("default", name, &rec)) {
        atomic_store_explicit(&ent->serial, rec.serial, memory_order_relaxed);
        if (dbreg_attach_store("default", name, &rec, ent, false, NULL, NULL) == DBREG_ATT_STARTED) {
            g_m2_attached++;
            return;
        }
    }
    if (ent) free_zone_db_entry(ent);
}
static int m2_put(const char *view, const char *zone, zone_db_entry_t *entry, int64_t source_id, uint32_t serial, const uint8_t digest[32], uint32_t settings, uint32_t *zid) {
    (void)view; (void)entry; (void)source_id; (void)serial; (void)digest; (void)settings; (void)zid;
    if (++g_m2_puts == 2 && dbreg_test_evict("default", zone)) g_m2_detached++;
    return -EIO;                                                         /* (not a full store: that refuses the version at the first put, the case `full-store`) */
}

static const char *g_self = "";
extern _Atomic bool db_store_test_no_early_bulk;
extern _Atomic bool db_store_test_no_tables_charge;
static int run_mode(const char *mode) {
    printf("[the zone store is the directory of the database zones: %s mode]\n", mode);
    atomic_store(&db_store_test_no_early_bulk, true);       /* (0.7 first-fill latency: the zones here are installed without passes, the scrub and the cleaner are tested: no unlogged fill from the start) */
    char dir[] = "/tmp/test_db_store.XXXXXX";
    if (!mkdtemp(dir)) { perror("mkdtemp"); return 1; }
    char sdir[600];
    snprintf(sdir, sizeof(sdir), "%s/s", dir);

    static server_config_t cfg;
    char conf[2048];
    snprintf(conf, sizeof(conf),
             "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; store \"%s\"; store-mode %s; "
             "store-threads 2; }; };\n"
             "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n", sdir, mode);
    CHECK(parse_named_conf(conf, &cfg) == 0);
    CHECK(cfg.database.store_dir && strcmp(cfg.database.store_dir, sdir) == 0 && cfg.database.store_threads == 2);
    atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
    rebuild_zone_db_from_config(&cfg, false);

    char msg[400];
    CHECK(dbdir() == NULL);                                                  /* (no store yet: the heap directory alone, as before 0.7) */
    CHECK(db_store_frontend_open(&cfg.database, false, (uid_t)-1, (gid_t)-1, msg, sizeof(msg)) && db_store_dir_fd() >= 0);
    CHECK(db_store_start(&cfg) && db_store_enabled());
    CHECK(dbdir() != NULL);
    db_store_counters_t c0, c1;

    int a[2], f[2], cs[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, a) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, f) == 0 && socketpair(AF_UNIX, SOCK_SEQPACKET, 0, cs) == 0);
    int ends[3] = { a[1], f[1], cs[1] };
    for (int i = 0; i < 3; i++) fcntl(ends[i], F_SETFL, fcntl(ends[i], F_GETFL, 0) | O_NONBLOCK);
    park_register_worker(0, -1);
    CHECK(db_ingest_start(a[1], cs[1], f[1]));
    pace_hold(true);                                                         /* (the ticker's round, a second later, does not come: it goes by the clock; the cache thread sleeps in the kernel) */
    {   /* (0.7 review, db-store#3) the store applies memory-limit as soon as it is resolved (db_ingest_start()), not from the ticker's first round a second later, and follows a change at once
         * (the cache thread, as after a reload; here a limit the test sets) */
        const uint64_t lim0 = dbreg_cache_limit();
        CHECK(lim0 != 0 && store_test_mem_limit(db_store_handle()) == lim0);
        dbreg_cache_set_limit(lim0 / 2);
        for (int i = 0; i < 6000 && store_test_mem_limit(db_store_handle()) != lim0 / 2; i++) (usleep)(5000);
        CHECK(store_test_mem_limit(db_store_handle()) == lim0 / 2);              /* (the cache thread looks every 50 ms) */
        dbreg_cache_set_limit(0);                                                  /* (the configured limit again) */
        for (int i = 0; i < 6000 && store_test_mem_limit(db_store_handle()) != lim0; i++) (usleep)(5000);
        CHECK(dbreg_cache_limit() == lim0 && store_test_mem_limit(db_store_handle()) == lim0);
    }
    pace_hold(false);
    static ch_t mainc, fetchc;
    ch_init(&mainc, a[0], KDB_FROM_BACKEND);
    ch_init_fetch(&fetchc, f[0], KDB_FROM_BACKEND);
    kdb_enc_t e;
    kdb_enc_init(&e);
    kdb_msg_t m;
    park_key_t k;
    kdb_enc_begin(&e, KDB_T_HELLO);
    kdb_enc_u16(&e, 1, KDB_VERSION); kdb_enc_str(&e, 2, "test-loader"); kdb_enc_str(&e, 3, "sqlite3"); kdb_enc_u32(&e, 4, 4242); kdb_enc_u32(&e, 5, KDB_FEAT_IMAGE | KDB_FEAT_BATCH_STATUS); kdb_enc_u32(&e, 6, ZONE_IMAGE_VERSION);       /* (round 3: BATCH_RESULT tag 7, the retry of a kept version) */
    kdb_enc_end(&e);
    ch_send(a[0], &e);
    CHECK(ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_CONFIG);
    CHECK(ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_DEBUG);

    store_t *st = db_store_handle();
    CHECK(st != NULL);
    memset(&g_wctx, 0, sizeof(g_wctx));
    g_query_bg_fetch = no_bg_fetch;                                          /* (a query for a zone that is out of memory would ask for it in the background) */
    g_query_bg_attach = no_bg_fetch;

    /* -- 1. an install goes to the store and is attached; the heap directory has none of these zones, and no snapshot is published for them */
    enum { NZ = 8 };
    char nm[NZ][24];
    zone_db_snapshot_t *snap0 = atomic_load(&g_zone_db_active);
    batch_begin(a[0], &e, 1, KDB_BATCH_STARTUP);
    for (int i = 0; i < NZ; i++) {
        snprintf(nm[i], sizeof(nm[i]), "a%d.test.", i);
        send_zone(a[0], &e, nm[i], (uint32_t)(i + 1), 0, 100 + i);
    }
    batch_end(a[0], &e, &mainc, 1, NZ, 0);
    db_store_counters(&c0);
    CHECK(c0.wt_put == NZ && c0.wt_errors == 0);
    {
        store_stats_t ss;
        store_stats(st, &ss);
        CHECK(ss.zones_stored == NZ);
        bool all = true, mem = true, heap_free = true;
        store_read_lock();
        for (int i = 0; i < NZ; i++) {
            char sn[24];
            snprintf(sn, sizeof(sn), "a%d.test", i);
            int vid = store_view_id(st, "default");
            uint32_t zid = vid >= 0 ? store_find(st, (uint16_t)vid, sn, strlen(sn)) : STORE_NONE;
            store_zone_t z;
            uint8_t dig[STORE_DIGEST_LEN];
            memset(dig, i + 1, sizeof(dig));
            if (zid == STORE_NONE || store_zone_get(st, zid, &z) != 0 || z.state != STORE_STATE_STORED || z.serial != (uint32_t)(i + 1) || z.source_id != 100 + i ||
                memcmp(z.digest, dig, sizeof(dig)) != 0 || z.img_len == 0)
                all = false;
            zref_t zr;
            if (!zref_of(nm[i], &zr) || !zr.entry || !zr.el || zr.zid != zid || !(zr.el->kind & ZDIR_K_STORED)) mem = false;
            rcu_aux_read_lock();
            if (zdir_find_exact(snapshot_find_view(acquire_zone_snapshot(), "default"), nm[i]) != NULL) heap_free = false;
            rcu_aux_read_unlock();
        }
        store_read_unlock();
        CHECK(all);
        CHECK(mem);                                                          /* (they are found through the store's index and the attach table) */
        CHECK(heap_free);                                                    /* (and not in the heap directory) */
        CHECK(dbdir()->attach_count() == NZ);
    }
    CHECK(atomic_load(&g_zone_db_active) == snap0);                          /* (no zone-database snapshot was published) */
    /* the same versions again (a later batch, nothing changed): the store has them, nothing is written */
    batch_begin(a[0], &e, 2, KDB_BATCH_DIFF);
    for (int i = 0; i < NZ; i++) send_zone(a[0], &e, nm[i], (uint32_t)(i + 1), 0, 100 + i);
    batch_end(a[0], &e, &mainc, 2, NZ, 0);
    db_store_counters(&c1);
    CHECK(c1.wt_put == c0.wt_put && c1.wt_skipped == c0.wt_skipped + NZ);

    /* -- 2. detach: the record stays, the element goes (nothing is published), the lookup finds the zone in the store alone */
    ans_t before[NQ + 2], after[NQ + 2];
    answers_of("a1.test.", before);
    CHECK(before[0].len > 12 && (before[0].b[3] & 0x0F) == 0 && before[2].len > 12);
    const uint64_t res_in = resident_bytes();
    zone_db_entry_t *old_entry = dbreg_lookup_entry("default", "a1.test.");
    const zone_image_t *old_img = old_entry ? atomic_load(&old_entry->rcu.active)->image : NULL;
    uint8_t *old_copy = NULL;
    size_t old_len = 0;
    if (old_img) {
        old_len = old_img->total_size;
        old_copy = malloc(old_len);
        if (old_copy) memcpy(old_copy, old_img, old_len);
    }
    size_t nel0, rb0, ib0, nel1, rb1, ib1;
    dbreg_dir_bytes(&nel0, &rb0, &ib0);
    CHECK(evict_zone("a1.test."));
    CHECK(resident_bytes() < res_in);
    CHECK(atomic_load(&g_zone_db_active) == snap0);
    CHECK(stored_only("a1.test."));
    dbreg_dir_bytes(&nel1, &rb1, &ib1);
    CHECK(nel1 + 1 == nel0);                                                 /* (the zone costs the registry nothing: its element is gone) */
    {
        zref_t z;
        CHECK(zref_of("a1.test.", &z) && z.serial == 2 && strcmp(zref_name(&z), "a1.test.") == 0 && z.hview && strcmp(z.hview, "default") == 0);
        CHECK(zref_of("A1.TEST", &z) && z.zid != ZREF_NOZID && strcmp(zref_name(&z), "a1.test.") == 0);        /* (case does not matter, nor the trailing dot) */
    }
    {   /* a query name of 900+ characters of escapes: the suffix that is the zone is found far beyond the 260 bytes the folded copy once had (ASan: no read past it), and names over 255 ask nothing */
        static char qn[1100];
        qn[0] = '\0';
        for (int k = 0; k < 225; k++) strcat(qn, "\x5c" "097");
        strcat(qn, ".A1.TEST.");
        rcu_aux_read_lock();
        zone_db_snapshot_t *s = acquire_zone_snapshot();
        zref_t z;
        bool ok = zref_find_suffix(snapshot_find_view(s, "default"), qn, &z);
        rcu_aux_read_unlock();
        CHECK(ok && z.zid != ZREF_NOZID && strcmp(zref_name(&z), "a1.test.") == 0);
        char big[300];
        memset(big, 'a', 255);
        big[255] = '\0';
        zref_clear(&z);
        CHECK(!dbdir()->find(0, big, 255, &z) || z.busy || z.zid == ZREF_NOZID);          /* (a name of the store's limit: the lookup is bounded by zref_t.name) */
    }
    dbdir_rec_t rec;
    CHECK(dbdir()->rec_get("default", "a1.test.", &rec) && rec.state == STORE_STATE_STORED && rec.serial == 2 && rec.source_id == 101);
    CHECK(!dbdir()->rec_get("default", "nosuch.test.", &rec));

    /* -- 3. attach at the worker's request: it wakes the worker, the loader is not asked, and the answers are the bytes they were */
    db_store_counters(&c0);
    CHECK(attach_by_worker("a1.test.", &k) == 1 && park_key_is(&k, "default", "a1.test."));
    {
        zref_t z;
        CHECK(zref_of("a1.test.", &z) && z.entry && z.el && atomic_load(&z.el->state) == ZDIR_ST_RESIDENT && zdir_serial(z.el) == 2);
        zone_version_t *v = z.entry ? atomic_load(&z.entry->rcu.active) : NULL;
        CHECK(v && v->image_free != NULL && v->counted && v->image && old_copy && v->image->total_size == old_len && memcmp(v->image, old_copy, old_len) == 0);
    }
    CHECK(!ch_next(&fetchc, &m, 150));                                       /* the loader was not asked */
    db_store_counters(&c1);
    CHECK(c1.attach_ok == c0.attach_ok + 1 && c1.versions_live == c0.versions_live + 1 && c1.attached_bytes > c0.attached_bytes);
    answers_of("a1.test.", after);
    CHECK(same_answers(before, after));
    CHECK(atomic_load(&g_zone_db_active) == snap0);

    /* -- 4. accounting: taken out again, the version's bytes are given back, the image goes back to the store */
    CHECK(evict_zone("a1.test."));
    zone_retire_process(true);
    for (int i = 0; i < 100; i++) {
        db_store_counters(&c1);
        if (c1.versions_live == c0.versions_live) break;
        zone_retire_process(true);
        usleep(20000);
    }
    db_store_counters(&c1);
    CHECK(c1.versions_live == c0.versions_live && c1.attached_bytes == c0.attached_bytes);
    CHECK(zone_bytes_underflows() == 0);
    CHECK(resident_bytes() < res_in);
    CHECK(attach_by_worker("a1.test.", &k) == 1);                            /* (and again) */
    answers_of("a1.test.", after);
    CHECK(same_answers(before, after));
    {
        zone_bytes_t zb;
        zone_bytes_get(ZBYTES_DB, &zb);
        CHECK(zb.resident + 4096 >= res_in && zb.resident <= res_in + 4096);
    }

    /* -- 5. the record of a zone is not there (deleted behind the server's back): the attach finds nothing and the zone is not a zone of the directory any more */
    CHECK(evict_zone("a3.test."));
    {
        store_read_lock();
        uint32_t zid = store_find(st, (uint16_t)store_view_id(st, "default"), "a3.test", 7);
        store_read_unlock();
        CHECK(zid != STORE_NONE && store_delete(st, zid) == 0);
    }
    {
        zref_t z;
        CHECK(!zref_of("a3.test.", &z));
        db_store_counters(&c0);
        CHECK(attach_by_worker("a3.test.", &k) != 1);
        db_store_counters(&c1);
        CHECK(c1.attach_fallback == c0.attach_fallback + 1);
    }

    /* damaged: a byte of the record changed.  The attach falls back to the fetch, the record is set back to "known", the loader sends the zone, and it is stored and attached */
    CHECK(damage_record(sdir, "a4.test."));
    CHECK(evict_zone("a4.test."));
    db_store_counters(&c0);
    CHECK(attach_by_worker("a4.test.", &k) == 0 && k.retry);
    db_store_counters(&c1);
    CHECK(c1.attach_damaged == c0.attach_damaged + 1);
    CHECK(ch_next(&fetchc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, "a4.test.") == 0);
    {
        zref_t z;
        CHECK(zref_of("a4.test.", &z) && z.entry == NULL && z.zid != ZREF_NOZID && z.zstate == ZREF_ST_KNOWN);     /* (set back to known: a query for it is read from the database) */
    }
    send_zone(f[0], &e, "a4.test.", 5, m.u.fetch_req.request_id, 104);
    CHECK(wake_for("a4.test.", &k, 5000) && !k.failed && !k.retry);
    CHECK(in_memory("a4.test."));
    {
        zref_t z;
        CHECK(zref_of("a4.test.", &z) && z.entry && z.serial == 0 && zdir_serial(z.el) == 5);
        store_zone_t zi;
        store_read_lock();
        uint32_t zid = store_find(st, (uint16_t)store_view_id(st, "default"), "a4.test", 7);
        CHECK(zid != STORE_NONE && store_zone_get(st, zid, &zi) == 0 && zi.state == STORE_STATE_STORED && zi.serial == 5);       /* (the install wrote it again) */
        store_read_unlock();
    }
    CHECK(evict_zone("a4.test.") && attach_by_worker("a4.test.", &k) == 1);
    CHECK(attach_by_worker("a4.test.", &k) == 1);                            /* (a second request for a zone that is in memory wakes the worker) */
    CHECK(attach_by_worker("none.test.", &k) != 1);
    CHECK(wake_for("none.test.", &k, 5000));                   /* (two keys: the attach thread's retry and the ingest thread's failure of a request for a zone it does not have, in either order) */

    /* review L2: a request for a zone id that has no record (a deleted zone, a cell that cannot be read, an id of another view): the store thread has no name to wake by.  It tells the workers of the claim the id, so that the queries that wait for it ask for their zones themselves (they were left to run into their time) */
    {
        drain_wakes();
        const uint16_t sv = (uint16_t)store_view_id(st, "default");
        const uint32_t bogus = 0x00ABCDEFu;
        CHECK(park_att_claim(sv, bogus, 0) == 1 && park_attach_zid(0, sv, bogus));
        park_att_requested(sv, bogus);
        bool gotz = false;
        for (int t = 0; t < 5000 && !gotz; t++) {
            park_key_t kz;
            if (park_wake_pop(park_wake_ring(0), &kz)) gotz = kz.ask == 2 && kz.key == (((uint64_t)sv << 32) | bogus);
            else usleep(1000);
        }
        CHECK(gotz);
        CHECK(park_att_take(sv, bogus) == PARK_ATT_ALL);                       /* (the claim was taken with it) */
    }

    /* 0.7 first-fill latency: the fill takes no place of fetch-concurrency; its own limit of bodies in flight, 128 for each worker of the fill (loader-threads - 1), 256..1024, while no request of a query waits.
     * Plan A C5: while P requests of queries wait it falls along max(R, fmax * FGP_HALF / (FGP_HALF + P)) (it fell to R at the first one), R the old share (a quarter of fetch-concurrency, at least one,
     * at most 32), and it is R while the store threads are behind or a checkpoint runs while an attach waits (saturated) */
    {
        extern uint32_t db_ingest_test_fill_limit(uint64_t p, bool sat, uint32_t conc, uint32_t lt);
        CHECK(db_ingest_test_fill_limit(0, false, 8, 1) == 256 && db_ingest_test_fill_limit(0, false, 256, 3) == 256);      /* (at least 256) */
        CHECK(db_ingest_test_fill_limit(0, false, 16, 4) == 384 && db_ingest_test_fill_limit(0, false, 16, 8) == 896 && db_ingest_test_fill_limit(0, false, 16, 16) == 1024);   /* (128 for each worker of the fill, at most 1024) */
        {   /* the table of the plan (fetch-concurrency 16, R = 4): lt = 1 (fmax 256) and lt = 8 (fmax 896) */
            static const uint64_t P[] = { 0, 1, 2, 4, 8, 16, 32, 64, 252 };
            static const uint32_t L1[] = { 256, 204, 170, 128, 85, 51, 28, 15, 4 }, L8[] = { 896, 716, 597, 448, 298, 179, 99, 52, 14 };
            for (size_t i = 0; i < sizeof P / sizeof P[0]; i++) {
                if (db_ingest_test_fill_limit(P[i], false, 16, 1) != L1[i] || db_ingest_test_fill_limit(P[i], false, 16, 8) != L8[i])
                    printf("  fill limit at P=%llu: lt=1 %u (want %u), lt=8 %u (want %u)\n", (unsigned long long)P[i], db_ingest_test_fill_limit(P[i], false, 16, 1), L1[i], db_ingest_test_fill_limit(P[i], false, 16, 8), L8[i]);
                CHECK(db_ingest_test_fill_limit(P[i], false, 16, 1) == L1[i] && db_ingest_test_fill_limit(P[i], false, 16, 8) == L8[i]);
            }
            CHECK(db_ingest_test_fill_limit(892, false, 16, 8) == 4 && db_ingest_test_fill_limit(0xFFFFFFFFull * 2, false, 16, 8) == 4);   /* (64-bit: no overflow) */
            const uint32_t lts[] = { 1, 8, 16 };
            for (size_t k = 0; k < 3; k++) {     /* (the curve never rises, and no step of P by one lowers it by more than fmax / 4) */
                const uint32_t fmax = db_ingest_test_fill_limit(0, false, 16, lts[k]);
                uint32_t prev = fmax, worst = 0;
                bool up = false;
                for (uint64_t p = 1; p <= 4096; p++) {
                    const uint32_t l = db_ingest_test_fill_limit(p, false, 16, lts[k]);
                    if (l > prev) up = true; else if (prev - l > worst) worst = prev - l;
                    prev = l;
                }
                if (up || worst > fmax / 4) printf("  fill limit curve lt=%u: rises %d, largest step %u (fmax %u)\n", lts[k], up, worst, fmax);
                CHECK(!up && worst <= fmax / 4 && prev == 4);
            }
        }
        CHECK(db_ingest_test_fill_limit(0, true, 8, 8) == 2 && db_ingest_test_fill_limit(1, true, 8, 8) == 2 && db_ingest_test_fill_limit(0, true, 16, 1) == 4);   /* (saturated: R, whatever P is) */
        CHECK(db_ingest_test_fill_limit(10, true, 256, 8) == 32 && db_ingest_test_fill_limit(1, true, 2, 1) == 1 && db_ingest_test_fill_limit(1, true, 64, 1) == 16);
        CHECK(db_ingest_test_fill_limit(5000, false, 256, 8) == 32);                        /* (R is the floor of the curve: a quarter of fetch-concurrency, at most 32) */
        {   /* the rule of the saturation (fill_hold_of(), plan A C4 and C5): the store threads behind on an attach ring, or a checkpoint while an attach waits; queries that wait lower the limit along the curve (C5), not to R */
            extern bool db_ingest_test_fill_hold(uint32_t wait, uint32_t att, bool behind, bool ck);
            CHECK(!db_ingest_test_fill_hold(0, 0, false, false) && !db_ingest_test_fill_hold(0, 40, false, false));   /* (a backlog of requests the store threads keep up with: on the curve, P = 40; was R at 32) */
            CHECK(!db_ingest_test_fill_hold(1, 0, false, false) && !db_ingest_test_fill_hold(2, 0, false, true));    /* (queries waiting: on the curve; was R at the first one) */
            CHECK(db_ingest_test_fill_hold(0, 0, true, false) && db_ingest_test_fill_hold(0, 1, true, false) && db_ingest_test_fill_hold(3, 0, true, false));
            CHECK(!db_ingest_test_fill_hold(0, 0, false, true));                              /* (a checkpoint with no attach waiting holds nothing: it held before C4) */
            CHECK(db_ingest_test_fill_hold(0, 1, false, true) && db_ingest_test_fill_hold(2, 1, false, true));
        }
        {   /* the places the lookups may take (lk_share()): three quarters, but one place is always left to the fetches of zones (the share was all of the places at 1 to 3) */
            extern uint32_t db_ingest_test_lk_share(uint32_t conc);
            CHECK(db_ingest_test_lk_share(1) == 1 && db_ingest_test_lk_share(2) == 1 && db_ingest_test_lk_share(3) == 2 && db_ingest_test_lk_share(4) == 3 && db_ingest_test_lk_share(5) == 4);
            CHECK(db_ingest_test_lk_share(8) == 6 && db_ingest_test_lk_share(16) == 12 && db_ingest_test_lk_share(256) == 192);
            for (uint32_t c = 2; c <= 256; c++) CHECK(db_ingest_test_lk_share(c) < c);
        }
    }

    /* -- a fetch of the zone is on its way (LOADING): the attach that finds it busy gives the queries that wait the park-timeout (a retry key) */
    CHECK(evict_zone("a2.test."));
    CHECK(dbreg_fetch_begin("default", "a2.test.") == DBREG_FETCH_STARTED);            /* (the zone is out of memory, its record is stored) */
    drain_wakes();
    db_store_counters(&c0);
    CHECK(attach_request("a2.test.") && wake_for("a2.test.", &k, 5000) && k.retry && !k.failed);
    db_store_counters(&c1);
    CHECK(c1.attach_busy == c0.attach_busy + 1);
    /* the same for a background attach (park_attach_request_bg(): no query claimed it): no worker waits for it, so no retry key goes to the workers (0.7 review: it went to every one) */
    drain_wakes();
    db_store_counters(&c0);
    CHECK(park_attach_request_bg("default", "a2.test."));
    for (int i = 0; i < 1000; i++) {
        db_store_counters(&c1);
        if (c1.attach_busy != c0.attach_busy) break;
        usleep(5000);
    }
    CHECK(c1.attach_busy == c0.attach_busy + 1);
    CHECK(!wake_for("a2.test.", &k, 300));
    dbreg_fetch_end("default", "a2.test.");
    CHECK(stored_only("a2.test."));                                          /* (the fetch that did not bring the zone leaves no element) */
    CHECK(attach_by_worker("a2.test.", &k) == 1);

    /* -- (round 3, rcu-log#1) a summary while a fetch of a zone of the store is on its way (its element: ZDIR_K_STORED, LOADING, no entry).  With the store the store is the directory: a batch summary
     *    is refused (the genuine loader sends none, CONFIG dir_only is not set), and dbreg_commit_cold() never queues an element of the store for the heap index.  Before, the element was queued in
     *    rv->adds and freed by the fetch's end (dbreg_fetch_end()) while it was there: the next delta read it after the free. */
    {
        batch_begin(a[0], &e, 50, KDB_BATCH_DIFF);
        send_zone(a[0], &e, "sm1.test.", 5, 0, 150);
        batch_end(a[0], &e, &mainc, 50, 1, 0);
        CHECK(in_memory("sm1.test.") && evict_zone("sm1.test.") && stored_only("sm1.test."));
        CHECK(dbreg_cache_limit() != 0);                                     /* (the summary is refused for the store, not for want of memory-limit) */
        CHECK(dbreg_fetch_begin("default", "sm1.test.") == DBREG_FETCH_STARTED);
        uint8_t dg[32];
        memset(dg, 5, sizeof(dg));
        const int cc = dbreg_commit_cold("default", "sm1.test.", 150, 5, dg, NULL);
        CHECK_MSG(cc == DBREG_COLD_RESIDENT && !(dbreg_test_flags("default", "sm1.test.") & ZDIR_F_QUEUED), "dbreg_commit_cold() of a stored element: %d, flags %#x", cc,
                  (unsigned)dbreg_test_flags("default", "sm1.test."));
        snapshot_apply_db_delta();                                           /* (the queue is empty before the element can go) */
        batch_begin(a[0], &e, 51, KDB_BATCH_DIFF);
        send_batch_summary(a[0], &e, "sm1.test.", 5, 150);
        kdb_enc_begin(&e, KDB_T_BATCH_END);
        kdb_enc_u64(&e, 1, 51); kdb_enc_u32(&e, 2, 1); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0);
        kdb_enc_end(&e);
        ch_send(a[0], &e);
        int st_sum = -1;
        while (ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type != KDB_T_BATCH_RESULT)
            if (m.type == KDB_T_ZONE_RESULT && strcmp(m.u.zone_result.name, "sm1.test.") == 0) st_sum = m.u.zone_result.status;
        CHECK_MSG(m.type == KDB_T_BATCH_RESULT && st_sum == KDB_ST_REJECTED && m.u.batch_result.n_rejected == 1 && m.u.batch_result.n_applied == 0,
                  "a batch summary with the store: status %d, applied %u, rejected %u", st_sum, m.u.batch_result.n_applied, m.u.batch_result.n_rejected);
        {   /* (round 3 review L1) the refusal is no verdict on the zone: the element of the fetch on its way stays (LOADING, so no second fetch), the good record is not marked refused */
            dbdir_rec_t r1;
            const bool hr = dbdir()->rec_get("default", "sm1.test.", &r1);
            const int fb = dbreg_fetch_begin("default", "sm1.test.");          /* (BUSY: the fetch is still on its way; STARTED: its element was dropped, a second fetch would go out) */
            CHECK_MSG(hr && !(r1.flags & STORE_F_REJECTED_NEW) && fb == DBREG_FETCH_BUSY,
                      "the refused summary: record %d flags %#x, a new fetch of the zone %d (%d: busy)", hr, hr ? (unsigned)r1.flags : 0u, fb, DBREG_FETCH_BUSY);
        }
        snapshot_apply_db_delta();
        dbreg_fetch_end("default", "sm1.test.");
        snapshot_apply_db_delta();
        CHECK(stored_only("sm1.test."));
        CHECK(dbreg_delete("default", "sm1.test.", 150) == 1);              /* (the other parts of this test count the zones a0..a7) */
        wait_retired();
    }
    /* -- (round 3, rcu-log#1, the delete sibling) the same commit, then the zone is deleted before the next delta (no fault needed): dbreg_delete_store() freed the element of the fetch at once
     *    while rv->adds still held it, and the delta read it (ASan: heap-use-after-free in dplan_db()).  Now the summary is refused and nothing of the store is in the queue. */
    {
        batch_begin(a[0], &e, 52, KDB_BATCH_DIFF);
        send_zone(a[0], &e, "sm2.test.", 5, 0, 151);
        batch_end(a[0], &e, &mainc, 52, 1, 0);
        CHECK(in_memory("sm2.test.") && evict_zone("sm2.test."));
        CHECK(dbreg_fetch_begin("default", "sm2.test.") == DBREG_FETCH_STARTED);
        uint8_t dg2[32];
        memset(dg2, 5, sizeof(dg2));
        const int cc2 = dbreg_commit_cold("default", "sm2.test.", 151, 5, dg2, NULL);   /* (the commit the summary made before the fix: the element of the fetch was queued) */
        CHECK(cc2 == DBREG_COLD_RESIDENT);
        CHECK_MSG(!(dbreg_test_flags("default", "sm2.test.") & ZDIR_F_QUEUED), "the element of the store is queued for the heap index: %#x", (unsigned)dbreg_test_flags("default", "sm2.test."));
        CHECK(dbreg_delete("default", "sm2.test.", 151) == 1);
        snapshot_apply_db_delta();                                           /* (before the fix: the delta read the freed element here) */
        dbreg_fetch_end("default", "sm2.test.");
        wait_retired();
        zref_t zs;
        CHECK(!zref_of("sm2.test.", &zs));
    }
    /* -- (round 3, H3-1, the defence) an element of the store in the queue of the heap directory's index is a bug (no path queues one now): were it there, the store's paths that free an
     *    element (the detach of an eviction, the delete) leave it to the queue, say so in the log, and the queue's end retires it (before: freed at once while rv->adds held it, and the delta read it) */
    {
        pace_hold(true);                                                     /* (as below at sm9.test.: the element stays in the queue) */
        batch_begin(a[0], &e, 53, KDB_BATCH_DIFF);
        send_zone(a[0], &e, "h31.test.", 5, 0, 171);
        batch_end(a[0], &e, &mainc, 53, 1, 0);
        CHECK(in_memory("h31.test."));
        const uint64_t d0 = dbreg_test_queued_defers();
        CHECK(dbreg_test_queue_elem("default", "h31.test."));
        const bool ev = dbreg_test_evict("default", "h31.test.");
        const uint64_t d1 = dbreg_test_queued_defers();
        CHECK_MSG(!ev && d1 == d0 + 1 && in_memory("h31.test."), "a queued element of the store: evicted %d (want 0), the defers %llu -> %llu", ev, (unsigned long long)d0, (unsigned long long)d1);
        CHECK(dbreg_delete("default", "h31.test.", 171) == 1);
        const uint64_t d2 = dbreg_test_queued_defers();
        CHECK_MSG(d2 == d1 + 1, "the delete of a queued element of the store: the defers %llu -> %llu", (unsigned long long)d1, (unsigned long long)d2);
        pace_hold(false);
        snapshot_apply_db_delta();                                           /* (before the fix: the delta read the element the delete freed) */
        wait_retired();
        zref_t zq;
        CHECK(!zref_of("h31.test.", &zq) && dbreg_lookup_entry("default", "h31.test.") == NULL);
    }
    /* -- (round 3, review M1) a primary of the store that is in memory becomes a secondary (domains.type): the heap directory does not take the element of the store (it was queued in rv->adds
     *    while it was still in the attach table, and the delete below freed it there: ASan, heap-use-after-free in dplan_db()).  The secondary is a new element of the heap directory; the
     *    element of the store leaves the registry and (review Low 1) waits in the attach table for the delta, or for the delete, which takes it at once. */
    {
        batch_begin(a[0], &e, 54, KDB_BATCH_DIFF);
        send_zone(a[0], &e, "sm3.test.", 5, 0, 152);
        batch_end(a[0], &e, &mainc, 54, 1, 0);
        zref_t z3;
        CHECK(in_memory("sm3.test.") && zref_of("sm3.test.", &z3) && z3.zid != ZREF_NOZID && dbdir()->attach_get(z3.zid) != NULL);
        batch_begin(a[0], &e, 55, KDB_BATCH_DIFF);
        uint8_t dg3[KDB_DIGEST_LEN];
        memset(dg3, 0xCD, sizeof(dg3));
        kdb_enc_begin(&e, KDB_T_ZONE_BEGIN);
        kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, "sm3.test."); kdb_enc_i64(&e, 3, 152); kdb_enc_u8(&e, 4, KDB_ZK_SECONDARY);
        kdb_enc_u32(&e, 5, 0); kdb_enc_u32(&e, 6, 0); kdb_enc_u64(&e, 7, 0); kdb_enc_bytes(&e, 8, dg3, sizeof(dg3));
        kdb_enc_str(&e, 9, "masters { 192.0.2.1; };");
        kdb_enc_end(&e);
        ch_send(a[0], &e);
        kdb_enc_begin(&e, KDB_T_ZONE_END);
        kdb_enc_u64(&e, 1, 0);
        kdb_enc_end(&e);
        ch_send(a[0], &e);
        batch_end(a[0], &e, &mainc, 55, 1, 0);
        zone_db_entry_t *se = dbreg_lookup_entry("default", "sm3.test.");
        const bool sec = se && se->is_secondary;
        bool w3 = false;
        const bool ok3 = sold_waits(z3.zid, z3.el, &w3);
        CHECK_MSG(sec && ok3, "a primary of the store turned secondary: secondary %d, the attach table has the old element of the store, out of the registry, until the delta %d (it waits %d; flags %#x)",
                  sec, ok3, w3, (unsigned)dbreg_test_flags("default", "sm3.test."));
        CHECK(dbreg_delete("default", "sm3.test.", 152) == 1);
        CHECK(dbdir()->attach_get(z3.zid) == NULL);                          /* (round 3 review, Low 1: the element that waited for the delta goes with the deleted zone, at once) */
        snapshot_apply_db_delta();                                           /* (before the fix: the delta read the freed element here) */
        wait_retired();
        CHECK(!in_memory("sm3.test.") && dbreg_lookup_entry("default", "sm3.test.") == NULL);
    }
    /* -- (round 3, EXTRA-1) a primary of the store that is in memory becomes a secondary (domains.type MASTER -> SLAVE, a batch through the ingest thread): the new secondary entry starts with a copy
     *    of the data the primary served, so a reader that asks all the time is answered through the commit, the delta and after it (before: the secondary entry was empty, and from the delta
     *    on the zone was not answered at all, DNS_NR_DROP, until its first transfer).  Its serial and timers are the SOA's, the expire clock starts at the change, the first refresh is due at
     *    once and asks for the whole zone; the old entry is closed to UPDATEs.  The transfer that does not come: the expire deadline passes, and the zone answers SERVFAIL, or with
     *    serve-stale its data (RFC 8767), as any secondary. */
    {
        batch_begin(a[0], &e, 57, KDB_BATCH_DIFF);
        send_zone(a[0], &e, "sm4.test.", 5, 0, 153);
        batch_end(a[0], &e, &mainc, 57, 1, 0);
        zref_t z4;
        CHECK(in_memory("sm4.test.") && zref_of("sm4.test.", &z4) && z4.zid != ZREF_NOZID && dbdir()->attach_get(z4.zid) == z4.el);
        zone_db_entry_t *old4 = dbreg_pin_entry("default", "sm4.test.");    /* (held by the test: its mark is read after the change) */
        CHECK(old4 != NULL && !entry_closed(old4));
        atomic_store(&g_rd_stop, false);
        atomic_store(&g_rd_ok, 0);
        atomic_store(&g_rd_gone, 0);
        atomic_store(&g_rd_refused, 0);
        atomic_store(&g_rd_bad, 0);
        atomic_store(&g_rd_pause_us, 0);
        pthread_t rt4;
        CHECK(pthread_create(&rt4, NULL, reader_thread, (void *)"www.sm4.test.") == 0);
        for (int i = 0; i < 2000 && atomic_load(&g_rd_ok) < 20; i++) usleep(1000);
        const uint64_t ok_before = atomic_load(&g_rd_ok);
        zone_db_snapshot_t *s4 = atomic_load(&g_zone_db_active);
        const time_t t4 = time(NULL);
        batch_begin(a[0], &e, 58, KDB_BATCH_DIFF);
        send_secondary(a[0], &e, "sm4.test.", 153);
        batch_end(a[0], &e, &mainc, 58, 1, 0);
        for (int i = 0; i < 2000 && atomic_load(&g_zone_db_active) == s4; i++) {      /* (the delta that publishes the new element: the ingest thread's, or this one) */
            snapshot_apply_db_delta();
            usleep(1000);
        }
        const uint64_t ok_pub = atomic_load(&g_rd_ok);
        for (int i = 0; i < 3000 && atomic_load(&g_rd_ok) < ok_pub + 50; i++) usleep(1000);   /* (the reader asks the published snapshot) */
        atomic_store(&g_rd_stop, true);
        pthread_join(rt4, NULL);
        const uint64_t ok4 = atomic_load(&g_rd_ok), gone4 = atomic_load(&g_rd_gone), bad4 = atomic_load(&g_rd_bad);
        printf("  EXTRA-1: a primary turned secondary: %llu answers before the change, %llu after the publication, %llu not answered, %llu wrong\n", (unsigned long long)ok_before,
               (unsigned long long)(ok4 - ok_pub), (unsigned long long)gone4, (unsigned long long)bad4);
        CHECK_MSG(atomic_load(&g_zone_db_active) != s4 && ok_before >= 20 && ok4 >= ok_pub + 50 && gone4 == 0 && bad4 == 0,
                  "the zone was not answered while it turned secondary: %llu not answered (%llu of them with a message: REFUSED or another rcode), %llu wrong, %llu after the publication", (unsigned long long)gone4,
                  (unsigned long long)atomic_load(&g_rd_refused), (unsigned long long)bad4, (unsigned long long)(ok4 - ok_pub));
        for (int i = 0; i < 5000 && dbdir()->attach_get(z4.zid) != NULL; i++) {     /* (the old element goes when the readers from before the publication are gone) */
            dbreg_sold_reap();
            usleep(1000);
        }
        zref_t n4;
        const bool f4 = zref_of("sm4.test.", &n4);
        zone_db_entry_t *ne4 = f4 ? n4.entry : NULL;                          /* (the registry's: nothing deletes it before the end of this block) */
        const zone_version_t *v4 = ne4 ? atomic_load(&ne4->rcu.active) : NULL;
        const zone_x_t *x4 = ne4 ? zone_x(ne4) : NULL;
        const time_t lok4 = ne4 ? atomic_load(&ne4->last_successful_transfer) : 0;
        CHECK_MSG(ne4 && ne4->is_secondary && n4.el && !(n4.el->kind & ZDIR_K_STORED) && v4 && v4->image && v4->image->n_rrs > 0 && atomic_load(&ne4->serial) == 5 &&
                  atomic_load(&ne4->refresh) == 3600 && atomic_load(&ne4->retry) == 600 && atomic_load(&ne4->expire) == 86400 && atomic_load(&ne4->expire_at) == 0 &&
                  lok4 >= t4 && lok4 <= time(NULL) && atomic_load(&ne4->refresh_now) && x4 && atomic_load(&x4->xfr_axfr_once) && atomic_load(&x4->xfr_take_any_serial) && dbdir()->attach_get(z4.zid) == NULL,
                  "the secondary after the delta: entry %d, secondary %d, data %d, serial %u, timers %u/%u/%u, expire_at %lld, last ok %lld (change at %lld), refresh now %d, AXFR once %d, any serial %d, the old element in the table %d",
                  ne4 != NULL, ne4 && ne4->is_secondary, v4 && v4->image && v4->image->n_rrs > 0, ne4 ? (unsigned)atomic_load(&ne4->serial) : 0u,
                  ne4 ? (unsigned)atomic_load(&ne4->refresh) : 0u, ne4 ? (unsigned)atomic_load(&ne4->retry) : 0u, ne4 ? (unsigned)atomic_load(&ne4->expire) : 0u,
                  ne4 ? (long long)atomic_load(&ne4->expire_at) : -1LL, (long long)lok4, (long long)t4, ne4 && atomic_load(&ne4->refresh_now), x4 && atomic_load(&x4->xfr_axfr_once), x4 && atomic_load(&x4->xfr_take_any_serial),
                  dbdir()->attach_get(z4.zid) != NULL);
        CHECK_MSG(old4 && entry_closed(old4), "the primary's entry is not closed to UPDATEs (an UPDATE of the window would be lost)");
        if (old4) xfr_entry_release(old4);
        if (ne4) {
            /* no transfer comes (the masters are not reachable): once the expire deadline has passed, SERVFAIL; with serve-stale the data (RFC 8767 §4, no secondary-stale-max) */
            CHECK(zone_expire_deadline(ne4) == lok4 + 86400);
            atomic_store(&ne4->last_successful_transfer, time(NULL) - 86400 - 10);
            uint8_t out4[1232];
            const bool ss0 = cfg.serve_stale;
            cfg.serve_stale = false;
            const int rl1 = ask_engine(&g_wctx, &g_cc, "www.sm4.test.", 1, out4);
            const int rc1 = rl1 > 12 ? (out4[3] & 0x0F) : -1;
            cfg.serve_stale = true;
            const int rl2 = ask_engine(&g_wctx, &g_cc, "www.sm4.test.", 1, out4);
            const int rc2 = rl2 > 12 ? (out4[3] & 0x0F) : -1, an2 = rl2 > 12 ? ((out4[6] << 8) | out4[7]) : -1;
            cfg.serve_stale = ss0;
            CHECK_MSG(rc1 == 2 && rc2 == 0 && an2 == 1, "the expired secondary: rcode %d without serve-stale (want 2), rcode %d and %d answers with it (want 0, 1)", rc1, rc2, an2);
        }
        CHECK(dbreg_delete("default", "sm4.test.", 153) == 1);
        snapshot_apply_db_delta();
        wait_retired();
        CHECK(!in_memory("sm4.test.") && dbreg_lookup_entry("default", "sm4.test.") == NULL);
    }
    /* -- (flake 150) a query that has asked the heap directory's index for the zone (not there yet) and not yet the store, while the delta publishes the secondary that replaces the primary: the old
     *    element must still be in the attach table when the query gets there (before: the delta took it out right after the publication, and the query found the zone in neither place: no answer, or
     *    REFUSED when the reconcile had marked the record as a zone that is not the store's).  The delta does not wait for the query. */
    /* 0: the delta; 1: the delta, and the record is marked; 2: a full rebuild; 3: the zone is deleted while the query waits: the old element goes at once (the id can be given to another zone) */
    static const char *const g150_what[4] = { "the delta", "the delta, not a store zone", "a full rebuild", "deleted meanwhile" };
    static const char *const g150_zone[4] = { "sm11.test.", "sm12.test.", "sm13.test.", "sm14.test." };
    static const char *const g150_gate[4] = { "sm11.test", "sm12.test", "sm13.test", "sm14.test" };
    static const char *const g150_q[4] = { "www.sm11.test.", "www.sm12.test.", "www.sm13.test.", "www.sm14.test." };
    for (int k = 0, tries = 0, bid = 9111; k < 4; k++, bid += 2) {
        const int64_t sid11 = 193 + k;
        const char *zn = g150_zone[k];
        batch_begin(a[0], &e, (uint64_t)bid, KDB_BATCH_DIFF);
        send_zone(a[0], &e, zn, 5, 0, sid11);
        batch_end(a[0], &e, &mainc, (uint64_t)bid, 1, 0);
        zref_t z11;
        CHECK(in_memory(zn) && zref_of(zn, &z11) && z11.zid != ZREF_NOZID && dbdir()->attach_get(z11.zid) == z11.el);
        g_gate_name = g150_gate[k];
        atomic_store(&g_gate_in, false);
        atomic_store(&g_gate_open, false);
        g_real_ops = atomic_load(&g_dbdir);
        g_spy_ops = *g_real_ops;
        g_spy_ops.find = gate_find;
        atomic_store(&g_dbdir, &g_spy_ops);
        gate_ask_t q11 = { g150_q[k], 0, 0, 0 };
        pthread_t gt;
        CHECK(pthread_create(&gt, NULL, gate_reader_thread, &q11) == 0);
        for (int i = 0; i < 10000 && !atomic_load(&g_gate_in); i++) usleep(1000);
        const bool in11 = atomic_load(&g_gate_in);
        zone_db_snapshot_t *s11 = atomic_load(&g_zone_db_active);
        static server_config_t cfgr;
        bool by_rebuild = true;
        const uint64_t nt0 = alias_test_notices();
        if (k == 0 && z11.el) z11.el->flags |= ZDIR_F_ALIAS;                /* (as a zone with ALIAS records: the scan is asked for again when the element has left the table) */
        if (k == 2) {                                                        /* (registered by this thread, so that the rebuild publishes it and not the ingest thread's delta) */
            char confr[2048];
            snprintf(confr, sizeof(confr),
                     "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; store \"%s\"; store-mode %s; "
                     "store-threads 2; }; };\n"
                     "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; zone \"static3.test\" { type master; }; };\n", sdir, mode);
            CHECK(parse_named_conf(confr, &cfgr) == 0);
            zone_db_entry_t *ne = db_ingest_new_entry("default", zn, NULL);
            CHECK(ne != NULL);
            uint8_t dg[32];
            memset(dg, 0xCD, sizeof(dg));
            bool shd = false;
            if (ne) {
                ne->kind = ZONE_KIND_SECONDARY;
                ne->is_secondary = true;
                CHECK(dbreg_commit("default", zn, ne, true, sid11, 0, dg, &shd) == 0);
            }
            const size_t reb0 = atomic_load(&g_dbreg_test_sold_rebuilt);
            atomic_store_explicit(&g_config_db.active, &cfgr, memory_order_release);
            rebuild_zone_db_from_config(&cfgr, false);
            by_rebuild = atomic_load(&g_dbreg_test_sold_rebuilt) == reb0 + 1;   /* (not when the ingest thread's delta came first: the case is made again) */
        } else {
            batch_begin(a[0], &e, (uint64_t)(bid + 1), KDB_BATCH_DIFF);
            send_secondary(a[0], &e, zn, sid11);
            batch_end(a[0], &e, &mainc, (uint64_t)(bid + 1), 1, 0);
        }
        for (int i = 0; i < 10000 && atomic_load(&g_zone_db_active) == s11; i++) {
            snapshot_apply_db_delta();
            usleep(1000);
        }
        for (int i = 0; i < 3; i++) dbreg_sold_reap();                       /* (the control thread's tick: the query is still there) */
        const bool pub11 = atomic_load(&g_zone_db_active) != s11;
        const uint64_t nt1 = alias_test_notices();
        const bool tab11 = dbdir()->attach_get(z11.zid) != NULL;
        const zone_db_entry_t **page = NULL;                                 /* (karictl's list: the zone once, though both elements are there) */
        size_t np = 0;
        char pcur[128];
        rcu_aux_read_lock();
        const int pr = obspage_select(acquire_zone_snapshot(), zn, NULL, 10, &page, &np, pcur, sizeof(pcur));
        rcu_aux_read_unlock();
        free(page);
        CHECK_MSG(pr == 0 && np == 1, "%s: the list of the zones has %s %zu times while the old element waits (result %d)", g150_what[k], zn, np, pr);
        if (k == 1) dbdir()->note_flags(z11.zid, STORE_F_NONSTORE, 0);       /* (what the reconcile does on a live server before the commit) */
        if (k == 3) {
            CHECK(dbreg_delete("default", zn, sid11) == 1);
            CHECK_MSG(dbdir()->attach_get(z11.zid) == NULL, "the zone was deleted while a query from before waited: its old element is still in the attach table");
        }
        atomic_store(&g_gate_open, true);
        pthread_join(gt, NULL);
        atomic_store(&g_dbdir, g_real_ops);
        printf("  flake 150 (%s): at the gate %d, published meanwhile %d, the old element in the table %d; the answer: length %d, rcode %d, answers %d\n", g150_what[k], in11, pub11, tab11, q11.rl,
               q11.rcode, q11.ancount);
        if (k != 3) {
            CHECK_MSG(in11 && pub11 && tab11 && q11.rcode == 0 && q11.ancount == 1,
                      "a query between the two probes while the zone turned secondary (%s): at the gate %d, published meanwhile %d, the old element in the table %d, length %d (%d: no answer), rcode %d, answers %d",
                      g150_what[k], in11, pub11, tab11, q11.rl, DNS_NR_DROP, q11.rcode, q11.ancount);
            bool gone = false;                                               /* the query is over: the old element goes with the next look */
            for (int i = 0; i < 5000 && !(gone = dbdir()->attach_get(z11.zid) == NULL); i++) {
                dbreg_sold_reap();
                usleep(1000);
            }
            if (k == 0) CHECK_MSG(nt1 > nt0 && alias_test_notices() > nt1, "ALIAS: notices %llu before, %llu after the publication, %llu after the old element left", (unsigned long long)nt0,
                                  (unsigned long long)nt1, (unsigned long long)alias_test_notices());
            CHECK_MSG(gone, "%s: the old element is still in the attach table after the last query from before the publication", g150_what[k]);
            CHECK(dbreg_delete("default", zn, sid11) == 1);
        } else {
            CHECK_MSG(in11 && pub11 && tab11 && q11.ancount != 1, "deleted meanwhile: at the gate %d, published %d, the old element before the delete %d, answers %d (want none)", in11, pub11, tab11, q11.ancount);
        }
        if (k == 2) {
            atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
            rebuild_zone_db_from_config(&cfg, false);
        }
        snapshot_apply_db_delta();
        wait_retired();
        CHECK(!in_memory(zn) && dbreg_lookup_entry("default", zn) == NULL && dbreg_pending_count() == 0);
        if (!by_rebuild) {
            CHECK_MSG(++tries < 10, "the ingest thread's delta published the change before the full rebuild %d times", tries);
            if (tries < 10) k--;
        }
    }
    /* -- (review L1) an element of the store that the queue of the heap index holds (a bug) is not set aside for the heap directory's new element: the end of the queue and the drain of the waiting
     *    elements would both retire it (a double free, and an element left in the attach table).  The change of kind is refused, as for an element without data: the zone keeps its primary. */
    {
        pace_hold(true);                                                     /* (no delta of the ingest thread at a time of its own: it would take the element out of the queue) */
        batch_begin(a[0], &e, 9101, KDB_BATCH_DIFF);
        send_zone(a[0], &e, "sm9.test.", 5, 0, 191);
        batch_end(a[0], &e, &mainc, 9101, 1, 0);
        zref_t z9;
        CHECK(in_memory("sm9.test.") && zref_of("sm9.test.", &z9) && z9.zid != ZREF_NOZID && dbdir()->attach_get(z9.zid) != NULL);
        CHECK(dbreg_test_queue_elem("default", "sm9.test."));
        batch_begin(a[0], &e, 9102, KDB_BATCH_DIFF);
        send_secondary(a[0], &e, "sm9.test.", 191);
        batch_end(a[0], &e, &mainc, 9102, 1, 0);
        zone_db_entry_t *pe9 = dbreg_lookup_entry("default", "sm9.test.");
        const bool kept9 = dbdir()->attach_get(z9.zid) == z9.el;               /* (still the registered element: not set aside, not marked DELETED) */
        CHECK_MSG(pe9 && !pe9->is_secondary && kept9 && !(dbreg_test_flags("default", "sm9.test.") & ZDIR_F_DELETED),
                  "a queued element of the store was replaced: entry %d, secondary %d, the element kept %d, flags %#x", pe9 != NULL, pe9 && pe9->is_secondary, kept9,
                  (unsigned)dbreg_test_flags("default", "sm9.test."));
        pace_hold(false);
        snapshot_apply_db_delta();                                           /* (before the fix: the queue's end retired the element, and the drain of the waiting ones retired it again) */
        wait_retired();
        CHECK(in_memory("sm9.test.") && dbdir()->attach_get(z9.zid) != NULL);
        CHECK(dbreg_delete("default", "sm9.test.", 191) == 1);
        snapshot_apply_db_delta();
        wait_retired();
        CHECK(!in_memory("sm9.test.") && dbdir()->attach_get(z9.zid) == NULL);
    }
    /* -- (review L7) the copy of a primary's data that turns secondary is held to the limits of the configuration (as a restart holds a stored copy): a zone over max-records 1 is not kept, the
     *    secondary answers when its first transfer is done (before: it served the copy now, and a restart made the stored copy KNOWN and the zone empty) */
    {
        batch_begin(a[0], &e, 9103, KDB_BATCH_DIFF);
        send_zone(a[0], &e, "sm10.test.", 5, 0, 192);
        batch_end(a[0], &e, &mainc, 9103, 1, 0);
        CHECK(in_memory("sm10.test."));
        cfg.zv.max_records = 1;
        cfg.zv.set |= ZV_MAX_RECORDS;
        batch_begin(a[0], &e, 9104, KDB_BATCH_DIFF);
        uint8_t dg10[KDB_DIGEST_LEN];
        memset(dg10, 0xCD, sizeof(dg10));
        kdb_enc_begin(&e, KDB_T_ZONE_BEGIN);
        kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, "sm10.test."); kdb_enc_i64(&e, 3, 192); kdb_enc_u8(&e, 4, KDB_ZK_SECONDARY);
        kdb_enc_u32(&e, 5, 0); kdb_enc_u32(&e, 6, 0); kdb_enc_u64(&e, 7, 0); kdb_enc_bytes(&e, 8, dg10, sizeof(dg10));
        kdb_enc_str(&e, 9, "masters { 192.0.2.1; };");
        kdb_enc_end(&e);
        ch_send(a[0], &e);
        kdb_enc_begin(&e, KDB_T_ZONE_END);
        kdb_enc_u64(&e, 1, 0);
        kdb_enc_end(&e);
        ch_send(a[0], &e);
        kdb_enc_begin(&e, KDB_T_BATCH_END);
        kdb_enc_u64(&e, 1, 9104); kdb_enc_u32(&e, 2, 1); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0);
        kdb_enc_end(&e);
        ch_send(a[0], &e);
        int st10 = -1;
        char why10[200] = "";
        while (ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type != KDB_T_BATCH_RESULT) {
            if (m.type == KDB_T_ZONE_RESULT) {
                st10 = m.u.zone_result.status;
                snprintf(why10, sizeof(why10), "%.*s", (int)m.u.zone_result.reason.len, m.u.zone_result.reason.p ? m.u.zone_result.reason.p : "");
            }
        }
        cfg.zv.set &= ~ZV_MAX_RECORDS;
        cfg.zv.max_records = 0;
        snapshot_apply_db_delta();
        zone_db_entry_t *ne10 = dbreg_lookup_entry("default", "sm10.test.");
        const zone_version_t *v10 = ne10 ? atomic_load(&ne10->rcu.active) : NULL;
        const zone_x_t *x10 = ne10 ? zone_x(ne10) : NULL;
        CHECK_MSG(ne10 && ne10->is_secondary && (!v10 || !v10->image || v10->image->n_rrs == 0) && !(x10 && atomic_load(&x10->xfr_take_any_serial)),
                  "the copy of a primary over the secondary's max-records was kept (result %d, \"%s\"): secondary %d, RRs %u, any serial %d", st10, why10, ne10 && ne10->is_secondary,
                  v10 && v10->image ? (unsigned)v10->image->n_rrs : 0u, x10 && atomic_load(&x10->xfr_take_any_serial));
        CHECK(dbreg_delete("default", "sm10.test.", 192) == 1);
        snapshot_apply_db_delta();
        wait_retired();
    }
    /* -- (round 3, EXTRA-1) the same change while the primary is being changed.  1: an UPDATE holds the primary's writer lock between the copy and the commit: the commit is put off (before:
     *    the old entry was left open when its lock was busy, and an UPDATE then went into an entry that goes, told NOERROR); 2: an UPDATE published a new version of the primary after the
     *    copy: the commit is refused and the secondary is made again from the new version (serial 6, not 5) */
    for (int mode = 1; mode <= 2; mode++) {
        char zn[32];
        snprintf(zn, sizeof(zn), "sm%d.test.", 4 + mode);
        batch_begin(a[0], &e, 59 + 2 * (uint64_t)mode, KDB_BATCH_DIFF);
        send_zone(a[0], &e, zn, 5, 0, 153 + mode);
        batch_end(a[0], &e, &mainc, 59 + 2 * (uint64_t)mode, 1, 0);
        zone_db_entry_t *old5 = dbreg_pin_entry("default", zn);
        CHECK(old5 != NULL && in_memory(zn));
        const uint64_t b0 = atomic_load(&db_ingest_test_handover_busy);
        g_ho_mode = mode;
        g_ho_busy0 = b0;
        g_ho_calls = 0;
        atomic_store(&g_ho_held, 0);
        atomic_store(&db_ingest_test_handover_hook, ho_hook);
        batch_begin(a[0], &e, 60 + 2 * (uint64_t)mode, KDB_BATCH_DIFF);
        send_secondary(a[0], &e, zn, 153 + mode);
        batch_end(a[0], &e, &mainc, 60 + 2 * (uint64_t)mode, 1, 0);
        atomic_store(&db_ingest_test_handover_hook, NULL);
        if (mode == 1) pthread_join(g_ho_th, NULL);
        snapshot_apply_db_delta();
        zone_db_entry_t *ne5 = dbreg_lookup_entry("default", zn);
        const uint64_t busy = atomic_load(&db_ingest_test_handover_busy) - b0;
        printf("  EXTRA-1 (%s): the commit was put off %llu time(s), copies %d, the secondary's serial %u\n", mode == 1 ? "the writer lock held" : "a version after the copy",
               (unsigned long long)busy, g_ho_calls, ne5 ? (unsigned)atomic_load(&ne5->serial) : 0u);
        CHECK_MSG(ne5 && ne5->is_secondary && busy >= 1 && g_ho_calls >= 2 && atomic_load(&ne5->serial) == (mode == 1 ? 5u : 6u) && old5 && entry_closed(old5),
                  "%s: secondary %d, put off %llu, copies %d, serial %u (want %u), the old entry closed %d", zn, ne5 && ne5->is_secondary, (unsigned long long)busy, g_ho_calls,
                  ne5 ? (unsigned)atomic_load(&ne5->serial) : 0u, mode == 1 ? 5u : 6u, old5 && entry_closed(old5));
        if (old5) xfr_entry_release(old5);
        CHECK(dbreg_delete("default", zn, 153 + mode) == 1);
        snapshot_apply_db_delta();
        wait_retired();
    }

    /* -- (M2 of the review of S5 + S6) the scrub finds the image of a zone that is attached damaged.  In MAP mode the zone serves the pages of the segment: it is taken out of memory, the record is KNOWN, and the zone is read from
     *    the database again (the answers are the ones it had).  In COPY mode the zone has a copy of its own and stays. */
    {
        const bool map = strcmp(mode, "copy") != 0;
        ans_t b5[NQ + 2], a5[NQ + 2];
        zref_t z5;
        CHECK(evict_zone("a5.test.") && attach_by_worker("a5.test.", &k) == 1);                  /* (attached from the store: its image is the store's) */
        CHECK(in_memory("a5.test.") && zref_of("a5.test.", &z5) && z5.entry);
        const zone_version_t *v5 = z5.entry ? atomic_load(&z5.entry->rcu.active) : NULL;
        CHECK(v5 && v5->image_free != NULL && v5->image_ref != NULL);
        answers_of("a5.test.", b5);
        CHECK(damage_record(sdir, "a5.test."));
        store_scrub_report_t srep;
        CHECK(store_scrub_run(st, &srep) == 0 && srep.bad_images >= 1);
        if (map) {
            for (int i = 0; i < 200 && in_memory("a5.test."); i++) usleep(25000);              /* (the tick asks again when the zone was busy) */
            CHECK(!in_memory("a5.test."));                                                       /* (before: it kept serving the damaged pages) */
            wait_retired();
            CHECK(zref_of("a5.test.", &z5) && z5.entry == NULL && z5.zid != ZREF_NOZID && z5.zstate == ZREF_ST_KNOWN);
            CHECK(dbdir()->rec_get("default", "a5.test.", &rec) && rec.state == STORE_STATE_KNOWN);
            CHECK(attach_by_worker("a5.test.", &k) == 0 && k.retry);                             /* (the next query reads it from the database) */
            CHECK(ch_next(&fetchc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, "a5.test.") == 0);
            send_zone(f[0], &e, "a5.test.", 6, m.u.fetch_req.request_id, 105);
            CHECK(wake_for("a5.test.", &k, 5000) && !k.failed && !k.retry);
            CHECK(in_memory("a5.test."));
        } else {
            usleep(300000);
            CHECK(in_memory("a5.test."));
            batch_begin(a[0], &e, 19, KDB_BATCH_DIFF);                                         /* (the record is KNOWN: the loader sends the zone again, and it is stored) */
            send_zone(a[0], &e, "a5.test.", 6, 0, 105);
            batch_end(a[0], &e, &mainc, 19, 1, 0);
            CHECK(dbdir()->rec_get("default", "a5.test.", &rec) && rec.state == STORE_STATE_STORED);
        }
        answers_of("a5.test.", a5);
        CHECK(same_answers(b5, a5));
        CHECK(zone_bytes_underflows() == 0);
    }

    /* -- (0.7 store) only the workers that asked are woken: worker 0 parks a query and asks, worker 1 does not (its ring stays empty); a worker that joins the claim of the zone is woken with it */
    {
        park_register_worker(1, -1);
        park_key_t k1;
        while (park_wake_pop(park_wake_ring(1), &k1)) {}
        (void)evict_zone("a1.test.");
        CHECK(attach_by_worker("a1.test.", &k) == 1 && park_key_is(&k, "default", "a1.test."));
        CHECK(!park_wake_pop(park_wake_ring(1), &k1) && !park_wake_pending(park_wake_ring(1)));
        zref_t z;
        (void)evict_zone("a1.test.");
        CHECK(zref_of("a1.test.", &z) && z.zid != ZREF_NOZID);
        drain_wakes();
        CHECK(park_att_claim((uint16_t)z.sview, z.zid, 0) == 1 && park_att_claim((uint16_t)z.sview, z.zid, 1) == 2);        /* (worker 1 joined before the request was made: it asks too) */
        CHECK(park_attach_zid(0, (uint16_t)z.sview, z.zid));
        park_att_requested((uint16_t)z.sview, z.zid);
        CHECK(wake_for("a1.test.", &k, 5000));
        for (int i = 0; i < 2000 && !park_wake_pending(park_wake_ring(1)); i++) usleep(1000);
        CHECK(park_wake_pop(park_wake_ring(1), &k1) && park_key_is(&k1, "default", "a1.test.") && !k1.failed && !k1.retry);
        CHECK(in_memory("a1.test."));
        park_unregister_worker(1);
    }

    /* -- (B1) a zone id that another zone has now: the claim was made for a zone that waited (a worker's query for "gone.test." parked for the attach of the id), the id is the record of "b1.test." when the store thread
     *    looks: the workers of the claim are woken by the name of the zone that is attached, and then told the id, so that the query for the zone that is gone asks for its own fetch (it was left to run to its park-timeout) */
    {
        zref_t zb;
        (void)evict_zone("a1.test.");
        CHECK(zref_of("a1.test.", &zb) && zb.zid != ZREF_NOZID);
        drain_wakes();
        const uint16_t sv = (uint16_t)zb.sview;
        CHECK(park_att_claim_tag(sv, zb.zid, 0, park_name_key("default", "gone.test.")) == 1 && park_attach_zid(0, sv, zb.zid));
        park_att_requested(sv, zb.zid);
        bool named = false, byid = false;
        for (int t = 0; t < 5000 && !byid; t++) {
            park_key_t kz;
            if (park_wake_pop(park_wake_ring(0), &kz)) {
                if (kz.ask == 0 && park_key_is(&kz, "default", "a1.test.")) named = true;
                else if (kz.ask == 2 && kz.key == (((uint64_t)sv << 32) | zb.zid)) byid = named;      /* (after the wake by name: the order of the ring) */
            } else {
                usleep(1000);
            }
        }
        CHECK(named && byid);
        CHECK(in_memory("a1.test."));
        /* the same claim made for the zone itself: no wake by the id (nothing was left behind) */
        (void)evict_zone("a1.test.");
        drain_wakes();
        CHECK(park_att_claim_tag(sv, zb.zid, 0, park_name_key("default", "a1.test.")) == 1 && park_attach_zid(0, sv, zb.zid));
        park_att_requested(sv, zb.zid);
        CHECK(wake_for("a1.test.", &k, 5000));
        usleep(50000);
        park_key_t kz2;
        bool idwake = false;
        while (park_wake_pop(park_wake_ring(0), &kz2)) idwake |= kz2.ask == 2;
        CHECK(!idwake);
        CHECK(in_memory("a1.test."));
    }

    /* -- the attach is one section of the registry's lock: what it finds at the commit is told apart (dbreg_attach_store(): resident, a fetch on its way, a record that is not the one that was read) */
    {
        dbdir_rec_t rec;
        CHECK(evict_zone("a1.test."));
        CHECK(dbdir()->rec_get("default", "a1.test.", &rec) && rec.state == STORE_STATE_STORED);
        CHECK(dbreg_fetch_begin("default", "a1.test.") == DBREG_FETCH_STARTED);
        zone_db_entry_t *ent = db_ingest_new_entry("default", "a1.test.", NULL);
        CHECK(ent != NULL && dbreg_attach_store("default", "a1.test.", &rec, ent, false, NULL, NULL) == DBREG_ATT_BUSY);       /* (a fetch has the zone) */
        /* the hook that dbreg_attach_store() calls under the registry's lock, once, whatever the outcome (the worker's staged element leaves its table in it: a later removal let a worker find an entry that an eviction retired) */
        g_hook_calls = 0;
        g_hook_locked = true;
        CHECK(dbreg_attach_store("default", "a1.test.", &rec, ent, false, under_lock_hook, NULL) == DBREG_ATT_BUSY && g_hook_calls == 1 && g_hook_locked);
        dbreg_fetch_end("default", "a1.test.");
        rec.serial += 1;
        rec.seq += 2;                                                                                                          /* (0.7 M4: the registry asks the store whether the record is as it was read, by its sequence word: a newer version has another one) */
        g_hook_calls = 0;
        CHECK(dbreg_attach_store("default", "a1.test.", &rec, ent, false, NULL, NULL) == DBREG_ATT_STALE);                      /* (the record is another version than the one that was read) */
        CHECK(dbreg_attach_store("default", "a1.test.", &rec, ent, false, under_lock_hook, NULL) == DBREG_ATT_STALE && g_hook_calls == 1 && g_hook_locked);
        free_zone_db_entry(ent);
        CHECK(attach_by_worker("a1.test.", &k) == 1);
        CHECK(dbdir()->rec_get("default", "a1.test.", &rec));
        ent = db_ingest_new_entry("default", "a1.test.", NULL);
        CHECK(ent != NULL && dbreg_attach_store("default", "a1.test.", &rec, ent, false, NULL, NULL) == DBREG_ATT_RESIDENT);   /* (in memory already) */
        CHECK(dbreg_attach_store("default", "a1.test.", &rec, ent, false, under_lock_hook, NULL) == DBREG_ATT_RESIDENT && g_hook_calls == 2 && g_hook_locked);
        free_zone_db_entry(ent);
    }

    /* -- 0.7 M4: dbreg_attach_store_n(): up to DBREG_ATT_BATCH attaches in one section of the lock, each judged as dbreg_attach_store() judges it.  The record that the store read has a sequence word; the
     * registry asks the store whether it is unchanged (one word), where it used to read the record again by name.  (The entries that it takes are tested through the hot list below: they need an image.) */
    {
        const char *nm[5] = { "a2.test.", "a4.test.", "a1.test.", "a5.test.", "a2.test." };
        dbdir_rec_t rcs[5];
        zone_db_entry_t *en[5];
        dbreg_att_item_t it[5];
        const bool a2_was = in_memory("a2.test."), a4_was = in_memory("a4.test."), a5_was = in_memory("a5.test.");
        (void)evict_zone("a2.test."); (void)evict_zone("a4.test."); (void)evict_zone("a5.test.");                       /* (the ones that are in memory leave it) */
        CHECK(!in_memory("a2.test.") && !in_memory("a4.test.") && !in_memory("a5.test.") && in_memory("a1.test."));
        for (int i = 0; i < 4; i++) {
            CHECK(dbdir()->rec_get("default", nm[i], &rcs[i]) && rcs[i].seq_set);
            en[i] = db_ingest_new_entry("default", nm[i], NULL);
            CHECK(en[i] != NULL);
        }
        CHECK(dbdir()->rec_unchanged(&rcs[0]));                                       /* (as it was read) */
        rcs[0].seq += 2; rcs[0].serial += 1;   /* a2: a version came after the record was read (the word moves, and the record is not the same version: the word alone is no reason, see W5d) */
        CHECK(!dbdir()->rec_unchanged(&rcs[0]));
        CHECK(dbreg_fetch_begin("default", "a4.test.") == DBREG_FETCH_STARTED);       /* a4: a fetch is on its way */
        rcs[3].seq_set = false;                                                       /* a5: a record that carries no sequence word is looked at again by name: another version */
        rcs[3].serial += 1;
        rcs[4] = rcs[0];
        en[4] = NULL;                                                                /* (not an entry of a store zone) */
        for (int i = 0; i < 5; i++) {
            it[i].view = "default";
            it[i].name = nm[i];
            it[i].rec = &rcs[i];
            it[i].entry = en[i];
            it[i].bg = false;
            it[i].result = -99;
        }
        dbreg_attach_store_n(it, 5);
        CHECK(it[0].result == DBREG_ATT_STALE && it[1].result == DBREG_ATT_BUSY && it[2].result == DBREG_ATT_RESIDENT && it[3].result == DBREG_ATT_STALE && it[4].result == DBREG_ATT_NOT);
        dbreg_fetch_end("default", "a4.test.");
        for (int i = 0; i < 4; i++) free_zone_db_entry(en[i]);                       /* (none of them was taken) */
        CHECK(!in_memory("a2.test.") && !in_memory("a4.test.") && !in_memory("a5.test."));
        dbreg_attach_store_n(it, 0);                                                 /* (nothing to do) */
        {
            /* more items than a batch: the registry takes DBREG_ATT_BATCH of them, and says NOT for the rest (the caller keeps their entries) */
            enum { BIG = DBREG_ATT_BATCH + 8 };
            static dbdir_rec_t rb;
            static zone_db_entry_t *eb[BIG];
            static dbreg_att_item_t ib[BIG];
            CHECK(in_memory("a1.test.") && dbdir()->rec_get("default", "a1.test.", &rb));
            for (int i = 0; i < BIG; i++) {
                eb[i] = db_ingest_new_entry("default", "a1.test.", NULL);
                ib[i].view = "default";
                ib[i].name = "a1.test.";
                ib[i].rec = &rb;
                ib[i].entry = eb[i];
                ib[i].bg = false;
                ib[i].result = -99;
            }
            dbreg_attach_store_n(ib, BIG);
            bool ok = true;
            for (int i = 0; i < BIG; i++) ok = ok && ib[i].result == (i < DBREG_ATT_BATCH ? DBREG_ATT_RESIDENT : DBREG_ATT_NOT);
            CHECK(ok);
            for (int i = 0; i < BIG; i++) free_zone_db_entry(eb[i]);
        }
        CHECK(dbdir()->attach_count() > 0);
        if (a2_was) CHECK(attach_by_worker("a2.test.", &k) == 1);                          /* (as it was) */
        if (a4_was) CHECK(attach_by_worker("a4.test.", &k) == 1);
        if (a5_was) CHECK(attach_by_worker("a5.test.", &k) == 1);
        {
            /* a batched job whose record changed (a version) between the read and the registration: the registry says STALE for it, and the store thread reads the record again and attaches the zone */
            CHECK(evict_zone("a2.test.") && !in_memory("a2.test."));
            db_store_counters_t cs0, cs1;
            db_store_counters(&cs0);
            atomic_store(&g_bh_arm, 1);
            db_store_test_batch_hook = batch_stale_hook;
            CHECK(attach_by_worker("a2.test.", &k) == 1);
            db_store_test_batch_hook = NULL;
            db_store_counters(&cs1);
            CHECK(atomic_load(&g_bh_arm) == 0);                                      /* (the hook changed the record of the job) */
            CHECK(in_memory("a2.test.") && cs1.attach_ok == cs0.attach_ok + 1);     /* (attached by the second try, counted once) */
        }
        {
            /* (round 3, db-store#1) the cell read again is another zone's now, one whose name has the same length (a3.test. for a2.test.): it is not attached under this name (before: the view
             * and the length matched, the image of a3 failed the apex check of a2, "damaged", and a2 was asked for again); the same for an attach by name with a zone id the caller read */
            CHECK(evict_zone("a2.test.") && !in_memory("a2.test."));
            zref_t z3;
            dbdir_rec_t r2;
            bool h3 = false;
            static const char *const other[] = { "a3.test.", "a4.test.", "a5.test.", "a6.test.", "a7.test.", "a1.test." };      /* (a zone of the store whose name has the length of a2's) */
            for (size_t o = 0; o < sizeof(other) / sizeof(other[0]) && !h3; o++) h3 = zref_of(other[o], &z3) && z3.zid != ZREF_NOZID;
            const bool h2 = dbdir()->rec_get("default", "a2.test.", &r2);
            CHECK_MSG(h3 && h2 && r2.state == STORE_STATE_STORED && z3.zid != r2.zid, "other zone: %d zid %u; a2: %d state %d", h3, (unsigned)z3.zid, h2, h2 ? (int)r2.state : -1);
            db_store_counters_t cs0, cs1;
            db_store_counters(&cs0);
            atomic_store(&db_store_test_stale_zid, z3.zid);
            atomic_store(&g_bh_arm, 1);
            db_store_test_batch_hook = batch_stale_hook;
            drain_wakes();
            CHECK(attach_request("a2.test."));
            const bool freq = ch_next(&fetchc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_FETCH_REQ;
            db_store_test_batch_hook = NULL;
            atomic_store(&db_store_test_stale_zid, 0);
            db_store_counters(&cs1);
            printf("  db-store#1: the other zone %s (zid %u); fetch asked %d (%s); attach ok %llu->%llu, stale %llu->%llu, damaged %llu->%llu, missing %llu->%llu, resident %llu->%llu, fallback %llu->%llu, in memory %d\n",
                   zref_name(&z3), (unsigned)z3.zid, freq, freq ? m.u.fetch_req.name : "-", (unsigned long long)cs0.attach_ok, (unsigned long long)cs1.attach_ok,
                   (unsigned long long)cs0.attach_stale, (unsigned long long)cs1.attach_stale, (unsigned long long)cs0.attach_damaged, (unsigned long long)cs1.attach_damaged,
                   (unsigned long long)cs0.attach_missing, (unsigned long long)cs1.attach_missing, (unsigned long long)cs0.attach_resident, (unsigned long long)cs1.attach_resident,
                   (unsigned long long)cs0.attach_fallback, (unsigned long long)cs1.attach_fallback, in_memory("a2.test."));
            CHECK(freq && strcmp(m.u.fetch_req.name, "a2.test.") == 0);   /* (the fallback: the zone is read from the database) */
            CHECK_MSG(cs1.attach_damaged == cs0.attach_damaged, "the record of another zone was taken for a2.test.: damaged %llu -> %llu",
                      (unsigned long long)cs0.attach_damaged, (unsigned long long)cs1.attach_damaged);
            send_zone(f[0], &e, "a2.test.", r2.serial, m.u.fetch_req.request_id, r2.source_id);
            CHECK(wake_for("a2.test.", &k, 5000) && !k.failed);
            for (int i = 0; i < 200 && !in_memory("a2.test."); i++) usleep(10000);
            CHECK(in_memory("a2.test."));
            CHECK(evict_zone("a2.test."));
            db_store_counters(&cs0);
            db_store_test_attach_zid("default", "a2.test.", z3.zid);
            db_store_counters(&cs1);
            CHECK_MSG(cs1.attach_damaged == cs0.attach_damaged && cs1.attach_missing == cs0.attach_missing + 1 && !in_memory("a2.test."),
                      "attach by name with another zone's id: damaged %llu -> %llu, missing %llu -> %llu", (unsigned long long)cs0.attach_damaged,
                      (unsigned long long)cs1.attach_damaged, (unsigned long long)cs0.attach_missing, (unsigned long long)cs1.attach_missing);
            CHECK(attach_by_worker("a2.test.", &k) == 1);                    /* (the zone is as it was) */
        }
    }

    /* -- the commit of an attach is conditional: a delete that comes after the record was read wins, nothing is made */
    CHECK(evict_zone("a0.test."));
    {
        dbdir_rec_t rec;
        CHECK(dbdir()->rec_get("default", "a0.test.", &rec) && rec.state == STORE_STATE_STORED && rec.serial == 1 && rec.source_id == 100);
        CHECK(dbreg_delete("default", "a0.test.", 100) == 1);
        zone_db_entry_t *ent = db_ingest_new_entry("default", "a0.test.", NULL);
        CHECK(ent != NULL);
        CHECK(dbreg_attach_store("default", "a0.test.", &rec, ent, false, NULL, NULL) == DBREG_ATT_STALE);       /* (the registry looks at the record again, inside its lock: it is gone) */
        free_zone_db_entry(ent);
        CHECK(!in_memory("a0.test."));
        zref_t z;
        CHECK(!zref_of("a0.test.", &z));                                     /* (deleted from the store too) */
        batch_begin(a[0], &e, 20, KDB_BATCH_DIFF);                           /* (and the loader may send it again) */
        send_zone(a[0], &e, "a0.test.", 1, 0, 100);
        batch_end(a[0], &e, &mainc, 20, 1, 0);
        CHECK(in_memory("a0.test."));
        /* a new entry for a zone that is in memory already (an install that was built before an attach made the zone resident, a SLAVE that becomes a primary) replaces the old one: the commit retires the
         * old entry for the readers that may hold it, and gives it back after the grace period.  The entry is made as an attach makes it, from the image of the record. */
        {
            typedef struct { store_t *st; store_img_t img; } timg_t;
            dbdir_rec_t rr;
            CHECK(dbdir()->rec_get("default", "a0.test.", &rr) && rr.state == STORE_STATE_STORED);
            timg_t *ti = calloc(1, sizeof(*ti));
            ti->st = st;
            store_read_lock();
            CHECK(store_image_read(st, rr.zid, &ti->img) == 0);
            store_read_unlock();
            zone_db_entry_t *ne = db_ingest_new_entry("default", "a0.test.", NULL);
            zone_version_t *nv = ti->img.data ? zone_version_new_ext((zone_image_t *)(uintptr_t)ti->img.data, ti->img.len, timg_free, ti) : NULL;
            CHECK(ne != NULL && nv != NULL);
            if (ne && nv) {
                atomic_store_explicit(&ne->serial, rr.serial, memory_order_relaxed);
                zone_install_version(ne, nv, NULL, false);
                bool shd = false;
                zone_db_entry_t *old = dbreg_lookup_entry("default", "a0.test.");
                CHECK(old != NULL && old != ne && dbreg_commit("default", "a0.test.", ne, true, rr.source_id, rr.serial, rr.digest, &shd) == 0);
                wait_retired();
                CHECK(dbreg_lookup_entry("default", "a0.test.") == ne && zone_bytes_underflows() == 0);
            }
        }
    }

    /* -- (0.7 review) a fetch brings a zone of the store back and the store cannot take the new version (a full disk): the zone goes to the heap directory, not into the element the fetch
     *    made for the record (a STORED element is never in the heap index: the next full rebuild of the index left the zone out, while the registry still called it resident) */
    CHECK(evict_zone("a0.test."));
    CHECK(dbreg_fetch_begin("default", "a0.test.") == DBREG_FETCH_STARTED);
    {
        typedef struct { store_t *st; store_img_t img; } timg_t;
        dbdir_rec_t rr;
        CHECK(dbdir()->rec_get("default", "a0.test.", &rr) && rr.state == STORE_STATE_STORED);
        timg_t *ti = calloc(1, sizeof(*ti));
        ti->st = st;
        store_read_lock();
        CHECK(store_image_read(st, rr.zid, &ti->img) == 0);
        store_read_unlock();
        zone_db_entry_t *ne = db_ingest_new_entry("default", "a0.test.", NULL);
        zone_version_t *nv = ti->img.data ? zone_version_new_ext((zone_image_t *)(uintptr_t)ti->img.data, ti->img.len, timg_free, ti) : NULL;
        CHECK(ne != NULL && nv != NULL);
        if (ne && nv) {
            atomic_store_explicit(&ne->serial, rr.serial, memory_order_relaxed);
            zone_install_version(ne, nv, NULL, false);
            g_real_ops = atomic_load(&g_dbdir);
            g_spy_ops = *g_real_ops;
            g_spy_ops.put = failing_put;
            atomic_store(&g_dbdir, &g_spy_ops);
            bool shd = false;
            const int cr = dbreg_commit("default", "a0.test.", ne, true, rr.source_id, rr.serial, rr.digest, &shd);
            atomic_store(&g_dbdir, g_real_ops);
            CHECK(cr == 0 && atomic_load(&g_failing_puts) >= 1 && dbreg_lookup_entry("default", "a0.test.") == ne);
            snapshot_apply_db_delta();
            CHECK(in_memory("a0.test."));
            /* a full rebuild of the index: a reload that adds a zone of the configuration to the view; then the configuration as it was */
            static server_config_t cfg2;
            char conf2[2048];
            snprintf(conf2, sizeof(conf2),
                     "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; store \"%s\"; store-mode %s; "
                     "store-threads 2; }; };\n"
                     "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; zone \"static2.test\" { type master; }; };\n", sdir, mode);
            CHECK(parse_named_conf(conf2, &cfg2) == 0);
            atomic_store_explicit(&g_config_db.active, &cfg2, memory_order_release);
            rebuild_zone_db_from_config(&cfg2, false);
            zref_t z;
            CHECK(zref_of("a0.test.", &z) && z.entry == ne);                          /* (the zone is served from its entry still) */
            CHECK(dbreg_fetch_begin("default", "a0.test.") == DBREG_FETCH_RESIDENT);
            atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
            rebuild_zone_db_from_config(&cfg, false);
            CHECK(zref_of("a0.test.", &z) && z.entry == ne);
        }
        dbreg_fetch_end("default", "a0.test.");
        /* back as before: the zone is deleted and comes from the loader again (a zone of the store) */
        CHECK(dbreg_delete("default", "a0.test.", 100) == 1);
        wait_retired();
        batch_begin(a[0], &e, 120, KDB_BATCH_DIFF);
        send_zone(a[0], &e, "a0.test.", 1, 0, 100);
        batch_end(a[0], &e, &mainc, 120, 1, 0);
        CHECK(in_memory("a0.test.") && dbdir()->rec_get("default", "a0.test.", &rr) && rr.state == STORE_STATE_STORED);
        snapshot_apply_db_delta();                                               /* (the heap zone left the index: published here; the checks below that no snapshot is published compare with this one) */
        snap0 = atomic_load(&g_zone_db_active);
    }

    /* -- (0.7 review R2 rcu-log#1) a resident ZDIR_K_STORED zone replaced with created=true while ops->put() fails:
     *    it must stay a pinned stored element (never queued into the heap index while still in the attach table) and survive eviction attempts without UAF. */
    {
        typedef struct { store_t *st; store_img_t img; } timg_t;
        dbdir_rec_t rr;
        CHECK(in_memory("a0.test.") && dbdir()->rec_get("default", "a0.test.", &rr) && rr.state == STORE_STATE_STORED);
        timg_t *ti = calloc(1, sizeof(*ti));
        ti->st = st;
        store_read_lock();
        CHECK(store_image_read(st, rr.zid, &ti->img) == 0);
        store_read_unlock();
        zone_db_entry_t *ne = db_ingest_new_entry("default", "a0.test.", NULL);
        zone_version_t *nv = ti->img.data ? zone_version_new_ext((zone_image_t *)(uintptr_t)ti->img.data, ti->img.len, timg_free, ti) : NULL;
        CHECK(ne != NULL && nv != NULL);
        if (ne && nv) {
            atomic_store_explicit(&ne->serial, rr.serial + 1, memory_order_relaxed);
            zone_install_version(ne, nv, NULL, false);
            g_real_ops = atomic_load(&g_dbdir);
            g_spy_ops = *g_real_ops;
            g_spy_ops.put = failing_put;
            atomic_store(&g_dbdir, &g_spy_ops);
            bool shd = false;
            const int cr = dbreg_commit("default", "a0.test.", ne, true, rr.source_id, rr.serial + 1, rr.digest, &shd);
            atomic_store(&g_dbdir, g_real_ops);
            CHECK(cr == 0 && dbreg_lookup_entry("default", "a0.test.") == ne);
            snapshot_apply_db_delta();
            /* Must remain in the attach table as a pinned stored element (not in the heap index, and eviction must not detach it) */
            CHECK(!evict_zone("a0.test."));
            wait_retired();
            zref_t z;
            CHECK(zref_of("a0.test.", &z) && z.entry == ne);
            /* A subsequent normal update restores the store record and clears the pin */
            batch_begin(a[0], &e, 121, KDB_BATCH_DIFF);
            send_zone(a[0], &e, "a0.test.", 2, 0, 100);
            batch_end(a[0], &e, &mainc, 121, 1, 0);
            CHECK(in_memory("a0.test."));
            snap0 = atomic_load(&g_zone_db_active);
        }
    }

    /* -- (round 3, rcu-log#2, the deciding test) two puts of the store fail, and in each window between the store path's -2 and the registry lock an attach makes the zone resident (the second
     *    time after the second put detached it): the one retry of the store path meets a resident element of the store again.  The heap path must not take it (it would queue an element of
     *    the store for the heap index, and the detach that follows frees it while queued): the version is refused, the zone keeps the one it has. */
    {
        dbdir_rec_t rr;
        CHECK(in_memory("a0.test.") && evict_zone("a0.test.") && dbdir()->rec_get("default", "a0.test.", &rr) && rr.state == STORE_STATE_STORED);
        zone_db_entry_t *ne = entry_from_store(st, "a0.test.", rr.serial + 1);
        CHECK(ne != NULL);
        if (ne) {
            g_m2_st = st;
            g_m2_hooks = g_m2_attached = g_m2_puts = g_m2_detached = 0;
            g_real_ops = atomic_load(&g_dbdir);
            g_spy_ops = *g_real_ops;
            g_spy_ops.put = m2_put;
            atomic_store(&g_dbdir, &g_spy_ops);
            dbreg_test_store_fallback_hook = m2_hook;
            bool shd = false;
            const int cr = dbreg_commit("default", "a0.test.", ne, true, rr.source_id, rr.serial + 1, rr.digest, &shd);
            dbreg_test_store_fallback_hook = NULL;
            atomic_store(&g_dbdir, g_real_ops);
            const uint16_t fl = dbreg_test_flags("default", "a0.test.");
            printf("  rcu-log#2: puts %d, windows %d, attaches %d, detaches %d; commit %d, flags %#x\n", g_m2_puts, g_m2_hooks, g_m2_attached, g_m2_detached, cr, (unsigned)fl);
            CHECK(g_m2_puts == 2 && g_m2_hooks == 2 && g_m2_attached == 2 && g_m2_detached == 1);         /* (the precondition was reached) */
            CHECK_MSG(!(fl & ZDIR_F_QUEUED), "an element of the store is queued for the heap index (flags %#x)", (unsigned)fl);
            CHECK(cr == DBREG_COMMIT_KEPT && dbreg_lookup_entry("default", "a0.test.") != ne && in_memory("a0.test."));   /* (refused: the zone keeps the version of the record) */
            snapshot_apply_db_delta();                                           /* (the queue is empty before anything can leave) */
            if (cr != 0) free_zone_db_entry(ne);
            wait_retired();
            snap0 = atomic_load(&g_zone_db_active);
        }
        /* (round 3 review L2) the same through the ingest thread: the refusal is not "out of memory" and no verdict on the zone, which serves the version of its record (the registry does not
         *  say "rejected" of it, its record is not marked) */
        CHECK(in_memory("a0.test.") && evict_zone("a0.test.") && dbdir()->rec_get("default", "a0.test.", &rr) && rr.state == STORE_STATE_STORED);
        g_m2_st = st;
        g_m2_hooks = g_m2_attached = g_m2_puts = g_m2_detached = 0;
        g_real_ops = atomic_load(&g_dbdir);
        g_spy_ops = *g_real_ops;
        g_spy_ops.put = m2_put;
        atomic_store(&g_dbdir, &g_spy_ops);
        dbreg_test_store_fallback_hook = m2_hook;
        batch_begin(a[0], &e, 56, KDB_BATCH_DIFF);
        send_zone(a[0], &e, "a0.test.", rr.serial + 1, 0, rr.source_id);
        kdb_enc_begin(&e, KDB_T_BATCH_END);
        kdb_enc_u64(&e, 1, 56); kdb_enc_u32(&e, 2, 1); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0);
        kdb_enc_end(&e);
        ch_send(a[0], &e);
        int st_k = -1;
        char why_k[160] = "";
        while (ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type != KDB_T_BATCH_RESULT)
            if (m.type == KDB_T_ZONE_RESULT && strcmp(m.u.zone_result.name, "a0.test.") == 0) {
                st_k = m.u.zone_result.status;
                snprintf(why_k, sizeof(why_k), "%.*s", m.u.zone_result.reason.p ? (int)m.u.zone_result.reason.len : 0, m.u.zone_result.reason.p ? m.u.zone_result.reason.p : "");
            }
        const int se_k = m.type == KDB_T_BATCH_RESULT ? (int)m.u.batch_result.store_error : -1;     /* (round 3, rcu-log#2: the loader is told to send the batch again) */
        dbreg_test_store_fallback_hook = NULL;
        atomic_store(&g_dbdir, g_real_ops);
        dbreg_info_t inf;
        memset(&inf, 0, sizeof(inf));
        const int ni = dbreg_find_info("default", "a0.test.", &inf, 1);
        dbdir_rec_t rk;
        const bool hk = dbdir()->rec_get("default", "a0.test.", &rk);
        printf("  rcu-log#2 through a batch: puts %d, windows %d, attaches %d; status %d (%s), last result %d, error \"%s\"\n", g_m2_puts, g_m2_hooks, g_m2_attached, st_k, why_k,
               (int)inf.last_result, inf.error);
        CHECK(g_m2_puts == 2 && g_m2_hooks == 2 && g_m2_attached == 2);
        CHECK_MSG(se_k == EAGAIN, "a kept version: BATCH_RESULT tag 7 is %d (want EAGAIN %d: the loader sends the change again)", se_k, EAGAIN);
        CHECK_MSG(st_k == KDB_ST_REJECTED && strstr(why_k, "out of memory") == NULL && ni == 1 && inf.last_result == DBREG_APPLIED && inf.error[0] == '\0' && hk &&
                  !(rk.flags & STORE_F_REJECTED_NEW) && in_memory("a0.test."),
                  "a version the store could not take while the zone is in memory from the store: status %d \"%s\", last result %d, error \"%s\"", st_k, why_k, (int)inf.last_result, inf.error);
        snapshot_apply_db_delta();
        wait_retired();
        snap0 = atomic_load(&g_zone_db_active);
    }

    /* -- a record whose image has the right checksum and a wrong structure (a forgery: the checksum is not keyed) is not served: it is found invalid at the attach */
    {
        uint8_t *forged = old_len ? malloc(old_len) : NULL;
        size_t at = 0;
        char vw[96];
        for (size_t off = sizeof(zone_image_t); forged && off < old_len && !at; off++) {
            for (int x = 0; x < 3 && !at; x++) {
                memcpy(forged, old_copy, old_len);
                forged[off] = x == 0 ? (uint8_t)(forged[off] ^ 0xff) : x == 1 ? 0xff : 0x00;
                if (forged[off] != old_copy[off] && zone_image_validate(forged, old_len, vw, sizeof(vw)) != 0) at = off;
            }
        }
        CHECK(forged && at != 0);
        store_zone_t zi;
        store_read_lock();
        uint32_t zid = store_find(st, (uint16_t)store_view_id(st, "default"), "a7.test", 7);
        CHECK(zid != STORE_NONE && store_zone_get(st, zid, &zi) == 0 && zi.state == STORE_STATE_STORED);
        store_read_unlock();
        store_meta_t meta;
        memset(&meta, 0, sizeof(meta));
        meta.source_id = zi.source_id; meta.source = zi.source; meta.flags = zi.flags; meta.serial = zi.serial; meta.settings = zi.settings;
        meta.stamp_gen = zi.stamp_gen; meta.stamp_time = zi.stamp_time;
        memcpy(meta.digest, zi.digest, sizeof(meta.digest));
        CHECK(forged && store_put(st, (uint16_t)store_view_id(st, "default"), "a7.test", 7, &meta, forged, old_len, NULL) == 0);
        CHECK(evict_zone("a7.test."));
        db_store_counters(&c0);
        CHECK(attach_by_worker("a7.test.", &k) == 0 && k.retry);
        db_store_counters(&c1);
        CHECK(c1.attach_damaged == c0.attach_damaged + 1 && c1.validated == c0.validated + 1);
        CHECK(ch_next(&fetchc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, "a7.test.") == 0);
        send_zone(f[0], &e, "a7.test.", 8, m.u.fetch_req.request_id, 107);
        CHECK(wake_for("a7.test.", &k, 5000) && !k.failed && !k.retry);
        CHECK(evict_zone("a7.test.") && attach_by_worker("a7.test.", &k) == 1);            /* (the install wrote a good record) */
        free(forged);
    }

    /* -- (0.7 review) the check of an image at an attach has no memory: no verdict, the image is not taken for damaged (the record stays STORED, not KNOWN); the zone is read from the database this
     *    time, and the next attach works */
    {
        extern _Atomic bool db_store_test_validate_oom;
        CHECK(evict_zone("a7.test."));
        db_store_counters(&c0);
        atomic_store(&db_store_test_validate_oom, true);
        CHECK(attach_by_worker("a7.test.", &k) == 0 && k.retry);
        atomic_store(&db_store_test_validate_oom, false);
        db_store_counters(&c1);
        CHECK(c1.attach_damaged == c0.attach_damaged);
        dbdir_rec_t r7;
        CHECK(dbdir()->rec_get("default", "a7.test.", &r7) && r7.state == STORE_STATE_STORED);
        CHECK(ch_next(&fetchc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, "a7.test.") == 0);
        send_zone(f[0], &e, "a7.test.", 8, m.u.fetch_req.request_id, 107);
        CHECK(wake_for("a7.test.", &k, 5000) && !k.failed && !k.retry);
        CHECK(evict_zone("a7.test.") && attach_by_worker("a7.test.", &k) == 1);
    }

    /* -- a new version of a zone in memory replaces it in place; the record follows */
    {
        batch_begin(a[0], &e, 21, KDB_BATCH_DIFF);
        send_zone(a[0], &e, "a6.test.", 40, 0, 106);
        batch_end(a[0], &e, &mainc, 21, 1, 0);
        zref_t z;
        CHECK(zref_of("a6.test.", &z) && z.entry && zdir_serial(z.el) == 40);
        CHECK(dbdir()->rec_get("default", "a6.test.", &rec) && rec.state == STORE_STATE_STORED && rec.serial == 40);
        CHECK(atomic_load(&g_zone_db_active) == snap0);
    }

    /* -- the lookup order: the heap directory first at every suffix, then the store (design 2.2) */
    {
        view_snapshot_t *dv;
        zone_db_snapshot_t *sn = acquire_retained_zone_snapshot();
        dv = snapshot_find_view(sn, "default");
        zref_t z;
        /* a zone of karidns.conf shadows a database zone of the same name: the loader's zone is stored, and not served */
        batch_begin(a[0], &e, 22, KDB_BATCH_DIFF);
        send_zone(a[0], &e, "static.test.", 3, 0, 150);
        CHECK(ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_ZONE_RESULT && m.u.zone_result.status == KDB_ST_SHADOWED);
        batch_end(a[0], &e, &mainc, 22, 1, 0);
        CHECK(dbdir()->rec_get("default", "static.test.", &rec) && rec.state == STORE_STATE_STORED && rec.serial == 3);
        rcu_aux_read_lock();
        CHECK(zref_find_suffix(dv, "www.static.test.", &z) && z.el && (z.el->kind & ZDIR_K_STATIC) && !(z.el->kind & ZDIR_K_STORED) && z.zid == ZREF_NOZID);
        CHECK(zref_find_suffix(dv, "STATIC.test.", &z) && z.el && (z.el->kind & ZDIR_K_STATIC));
        rcu_aux_read_unlock();
        /* a longer database apex wins over a shorter zone of karidns.conf */
        batch_begin(a[0], &e, 23, KDB_BATCH_DIFF);
        send_zone(a[0], &e, "x.static.test.", 1, 0, 151);
        batch_end(a[0], &e, &mainc, 23, 1, 0);
        rcu_aux_read_lock();
        CHECK(zref_find_suffix(dv, "www.x.static.test.", &z) && z.zid != ZREF_NOZID && z.entry && strcmp(z.entry->domain, "x.static.test.") == 0);
        CHECK(zref_find_suffix(dv, "www.y.static.test.", &z) && z.zid == ZREF_NOZID && (z.el->kind & ZDIR_K_STATIC));
        rcu_aux_read_unlock();
        /* a catalog member (an element of the heap directory) hides a database zone of the same name: a directory of this one name, in the view of the store */
        {
            static zone_db_entry_t cat_entry;
            memset(&cat_entry, 0, sizeof(cat_entry));
            cat_entry.domain = "a2.test.";
            cat_entry.view_name = "default";
            cat_entry.is_catalog_member = true;
            cat_entry.kind = ZONE_KIND_SECONDARY;
            cat_entry.is_secondary = true;
            zone_db_entry_t *ents[1] = { &cat_entry };
            view_snapshot_t cv;
            memset(&cv, 0, sizeof(cv));
            cv.name = (char *)"default";
            CHECK(view_set_entries(&cv, ents, 1));
            CHECK(in_memory("a2.test."));
            rcu_aux_read_lock();
            CHECK(zref_find_suffix(&cv, "www.a2.test.", &z) && z.el && z.entry == &cat_entry && z.zid == ZREF_NOZID);     /* (the member, not the stored zone of that name) */
            CHECK(zref_find_suffix(&cv, "www.a5.test.", &z) && z.zid != ZREF_NOZID);                                        /* (the others come from the store) */
            rcu_aux_read_unlock();
            view_clear_dir(&cv);
        }
        /* a zone shared by in-view from the database of another view: the name is in the view's table, the zone is the owner's, in memory or in the store */
        {
            view_snapshot_t iv;
            memset(&iv, 0, sizeof(iv));
            iv.name = (char *)"other";
            CHECK(view_ivdb_alloc(&iv, 2));
            CHECK(view_ivdb_add(&iv, "a5.test.", dv));
            CHECK(view_ivdb_add(&iv, "a1.test.", dv));
            CHECK(evict_zone("a1.test."));
            rcu_aux_read_lock();
            CHECK(zref_find_suffix(&iv, "www.a5.test.", &z) && z.entry && z.zid != ZREF_NOZID && z.hview && strcmp(z.hview, "default") == 0);
            CHECK(zref_find_suffix(&iv, "www.a1.test.", &z) && z.entry == NULL && z.zid != ZREF_NOZID && z.zstate == ZREF_ST_ABSENT && strcmp(z.hview, "default") == 0);
            CHECK(!zref_find_suffix(&iv, "www.a2.test.", &z));                                                             /* (not a name of this view) */
            rcu_aux_read_unlock();
            CHECK(attach_by_worker("a1.test.", &k) == 1);
            view_ivdb_free(&iv);
        }
        /* a stub of the view (zone "x" { in-view "owner"; }) hides a zone of that name in the view's own database, as a zone { } block does (D-PRIO): the owner has none, the name is nobody's */
        {
            view_snapshot_t owner, own;
            memset(&owner, 0, sizeof(owner));
            memset(&own, 0, sizeof(own));
            owner.name = (char *)"owner";
            own.name = (char *)"default";
            CHECK(in_memory("a2.test."));
            rcu_aux_read_lock();
            CHECK(zref_find_suffix(&own, "www.a2.test.", &z) && z.zid != ZREF_NOZID);          /* (no stub: the zone of the view's own database) */
            rcu_aux_read_unlock();
            CHECK(view_ivdb_alloc(&own, 1) && view_ivdb_add(&own, "a2.test.", &owner));
            rcu_aux_read_lock();
            CHECK(!zref_find_suffix(&own, "www.a2.test.", &z));                                  /* (the stub hides it, the owner has no such zone) */
            CHECK(!zref_find_exact(&own, "a2.test.", &z));
            CHECK(zref_find_suffix(&own, "www.a5.test.", &z) && z.zid != ZREF_NOZID);          /* (the other zones are the view's own) */
            rcu_aux_read_unlock();
            view_ivdb_free(&own);
        }
        /* DS at the apex of a child zone is answered by the parent (R-32), a parent that is not in memory is the zone to wait for */
        batch_begin(a[0], &e, 24, KDB_BATCH_DIFF);
        send_zone(a[0], &e, "dsp.test.", 1, 0, 160);
        send_zone(a[0], &e, "c.dsp.test.", 1, 0, 161);
        batch_end(a[0], &e, &mainc, 24, 2, 0);
        zone_db_entry_t *ent;
        rcu_aux_read_lock();
        ent = find_zone_for_query_zref(dv, "c.dsp.test.", 43, &z);
        CHECK(ent && strcmp(ent->domain, "dsp.test.") == 0 && z.zid != ZREF_NOZID);
        ent = find_zone_for_query_zref(dv, "c.dsp.test.", 1, &z);
        CHECK(ent && strcmp(ent->domain, "c.dsp.test.") == 0);
        ent = find_zone_for_query_zref(dv, "www.c.dsp.test.", 43, &z);
        CHECK(ent && strcmp(ent->domain, "c.dsp.test.") == 0);               /* (a name inside the child is the child's) */
        rcu_aux_read_unlock();
        CHECK(evict_zone("dsp.test."));
        rcu_aux_read_lock();
        ent = find_zone_for_query_zref(dv, "c.dsp.test.", 43, &z);
        CHECK(ent == NULL && zref_present(&z) && z.entry == NULL && strcmp(zref_name(&z), "dsp.test.") == 0 && z.zstate == ZREF_ST_ABSENT);       /* (the parent is the zone to wait for) */
        rcu_aux_read_unlock();
        CHECK(attach_by_worker("dsp.test.", &k) == 1);
        /* ... and a child that is not in memory is not: the parent has the answer */
        CHECK(evict_zone("c.dsp.test."));
        rcu_aux_read_lock();
        ent = find_zone_for_query_zref(dv, "c.dsp.test.", 43, &z);
        CHECK(ent && strcmp(ent->domain, "dsp.test.") == 0);
        ent = find_zone_for_query_zref(dv, "c.dsp.test.", 1, &z);
        CHECK(ent == NULL && zref_present(&z) && strcmp(zref_name(&z), "c.dsp.test.") == 0);
        ent = find_zone_for_query_zref(dv, "www.c.dsp.test.", 43, &z);
        CHECK(ent == NULL && zref_present(&z) && strcmp(zref_name(&z), "c.dsp.test.") == 0);
        rcu_aux_read_unlock();
        CHECK(attach_by_worker("c.dsp.test.", &k) == 1);
        /* the depth skip: a name much deeper than any stored zone does not make a probe for every suffix */
        g_real_ops = atomic_load(&g_dbdir);
        g_spy_ops = *g_real_ops;
        g_spy_ops.find = counting_find;
        atomic_store(&g_dbdir, &g_spy_ops);
        const unsigned dmax = g_real_ops->depth_max(g_real_ops->view_sid("default"));
        CHECK(dmax == 3);                                                    /* c.dsp.test */
        CHECK(find_calls_for(dv, "a.b.c.d.e.f.g.h.a5.test.", &z) == 2 && z.entry && strcmp(z.entry->domain, "a5.test.") == 0);        /* (the 10-label name: nothing is asked above 3 labels; h.a5.test misses, a5.test hits) */
        const unsigned dmin = g_real_ops->depth_min(g_real_ops->view_sid("default"));
        CHECK(dmin == 2);                                                    /* (0.7: the stored zones of this view have 2 labels and more: a5.test, dsp.test) */
        CHECK(find_calls_for(dv, "w.x.y.z.nomatch.invalid.", &z) == 2 && !zref_present(&z));          /* (3 labels and fewer, 2 and more: z.nomatch.invalid, nomatch.invalid; not "invalid" nor the root, which no stored zone is) */
        CHECK(find_calls_for(dv, "www.c.dsp.test.", &z) == 1 && z.entry);
        atomic_store(&g_dbdir, g_real_ops);
        release_zone_snapshot(sn);
    }

    /* -- (round 3, EXTRA-2) the zone of karidns.conf that hid static.test. (a zone of the store, in memory, out of the attach table) leaves the configuration: the zone of the store is put back
     *    in the attach table and answered (before: it stayed in memory, found by no query, never taken out; every query parked for an attach the registry answered "resident").  No room in the
     *    table: it leaves memory and is attached from its record by the next query.  The configuration comes back: the zone of karidns.conf wins again. */
    {
        static server_config_t cfgx;
        char confx[2048];
        snprintf(confx, sizeof(confx),
                 "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; store \"%s\"; store-mode %s; "
                 "store-threads 2; }; };\n"
                 "view \"default\" { match-clients { any; }; zone \"cat.test\" { type master; file \"%s/cat.zone\"; catalog-zone yes; }; };\n", sdir, mode, dir);
        CHECK(parse_named_conf(confx, &cfgx) == 0);
        dbdir_rec_t rs;
        zone_db_entry_t *se = dbreg_lookup_entry("default", "static.test.");
        CHECK(se != NULL && dbdir()->rec_get("default", "static.test.", &rs) && dbdir()->attach_get(rs.zid) == NULL);       /* (in memory, hidden: out of the table) */
        for (int round = 0; round < 2; round++) {
            if (round == 1) {                                                /* (again, with no room in the table: the zone leaves memory instead) */
                batch_begin(a[0], &e, 26, KDB_BATCH_DIFF);
                send_zone(a[0], &e, "static.test.", 4, 0, 150);                /* (a new version while it is hidden: out of the table again) */
                CHECK(ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_ZONE_RESULT && m.u.zone_result.status == KDB_ST_SHADOWED);
                batch_end(a[0], &e, &mainc, 26, 1, 0);
                se = dbreg_lookup_entry("default", "static.test.");
                CHECK(se != NULL && dbdir()->attach_get(rs.zid) == NULL);
                db_store_test_attach_reserve_fail = 1;
            }
            atomic_store_explicit(&g_config_db.active, &cfgx, memory_order_release);
            rebuild_zone_db_from_config(&cfgx, false);
            db_store_test_attach_reserve_fail = 0;
            uint8_t outs[1232];
            const zdir_elem_t *ae = dbdir()->attach_get(rs.zid);
            const bool resident = dbreg_lookup_entry("default", "static.test.") != NULL;
            int rl = ask_engine(&g_wctx, &g_cc, "www.static.test.", 1, outs);
            if (round == 1 && rl == DNS_NR_DROP && attach_by_worker("static.test.", &k) == 1) rl = ask_engine(&g_wctx, &g_cc, "www.static.test.", 1, outs);
            printf("  EXTRA-2 (%s): in the attach table %d, in memory %d, answer %d (rcode %d)\n", round == 0 ? "room" : "no room", ae != NULL, resident, rl, rl > 12 ? outs[3] & 0x0F : -1);
            CHECK_MSG(round == 0 ? (ae != NULL && resident) : (ae == NULL && !resident),
                      "the zone of the store shown again (%s): in the attach table %d, in memory %d", round == 0 ? "room" : "no room", ae != NULL, resident);
            CHECK_MSG(rl > 12 && (outs[3] & 0x0F) == 0 && ((outs[6] << 8) | outs[7]) == 1, "static.test. is not answered from the store after its zone of karidns.conf left: %d", rl);
            atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
            rebuild_zone_db_from_config(&cfg, false);
            zref_t zs;
            rcu_aux_read_lock();
            const bool st_wins = zref_find_suffix(snapshot_find_view(acquire_zone_snapshot(), "default"), "www.static.test.", &zs) && zs.el && (zs.el->kind & ZDIR_K_STATIC);
            rcu_aux_read_unlock();
            CHECK(st_wins);
        }
    }
    /* -- (round 3, the catalog sibling of EXTRA-2) a zone of the store comes while a catalog member has its name: the zone wins (D17-1) and the member goes.  The zone of the store is never put in
     *    the index of the heap directory (before: a plan put it there, and the delete of the store retired it while the index still had it), it is attached and answered.  Then the other order: the zone
     *    is there first, in memory, only stored, or only known (no image): no member is made, until the zone is deleted */
    {
        static server_config_t cfgc;
        char confc[2048];
        snprintf(confc, sizeof(confc),
                 "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; store \"%s\"; store-mode %s; "
                 "store-threads 2; }; };\n"
                 "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; zone \"cat.test\" { type master; catalog-zone yes; }; };\n", sdir, mode);
        CHECK(parse_named_conf(confc, &cfgc) == 0);
        atomic_store_explicit(&g_config_db.active, &cfgc, memory_order_release);
        rebuild_zone_db_from_config(&cfgc, false);
        const zone_config_t *catcfg = NULL;
        for (view_config_t *v = cfgc.views; v; v = v->next)
            for (zone_config_t *zc = v->zones; zc; zc = zc->next)
                if (zc->is_catalog) catcfg = zc;
        zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
        zone_db_entry_t *cat = find_zone_exact_in_view(snapshot_find_view(s, "default"), "cat.test.");
        release_zone_snapshot(s);
        CHECK(cat != NULL && catcfg != NULL);
        CHECK(cat && catcfg && rebuild_zone_db_snapshot(NULL, "default", cat, catcfg, one_member("cm1.test."), 1) != NULL);
        CHECK(member_served("cm1.test."));
        dbreg_cache_stats_t cp[2];
        dbreg_cache_stats(&cp[0]);
        /* (review L3) the room in the attach table that the plan asks for first is best effort: with none, the change is published all the same (before: the plan failed, and so did every change
         * of every view, for as long as the table could not grow) and the zone is attached by store_unhide_locked() or, with no room there either, leaves memory */
        db_store_test_attach_reserve_fail = 1;
        batch_begin(a[0], &e, 27, KDB_BATCH_DIFF);
        send_zone(a[0], &e, "cm1.test.", 3, 0, 170);
        batch_end(a[0], &e, &mainc, 27, 1, 0);
        dbdir_rec_t rc1;
        CHECK(dbdir()->rec_get("default", "cm1.test.", &rc1) && rc1.state == STORE_STATE_STORED);
        for (int w = 0; w < 1000 && member_served("cm1.test."); w++) usleep(10000);       /* (the delta is at most a second behind the batch) */
        CHECK(!member_served("cm1.test."));
        dbreg_cache_stats(&cp[1]);
        CHECK_MSG(cp[1].pinned_bytes == cp[0].pinned_bytes, "the pinned total: %llu bytes, %llu after the zone that a member hid was shown (want the same)",
                  (unsigned long long)cp[0].pinned_bytes, (unsigned long long)cp[1].pinned_bytes);
        CHECK(db_store_test_attach_reserve_fail == 0);                       /* (the plan asked for the room, and was refused) */
        db_store_test_attach_reserve_fail = 0;
        s = acquire_retained_zone_snapshot();
        const zdir_elem_t *hx = zdir_find_exact(snapshot_find_view(s, "default"), "cm1.test.");          /* (the index of the heap directory alone) */
        const bool hx_stored = hx && (hx->kind & ZDIR_K_STORED);
        release_zone_snapshot(s);
        const zdir_elem_t *ae = dbdir()->attach_get(rc1.zid);
        uint8_t outc[1232];
        int rl = ask_engine(&g_wctx, &g_cc, "www.cm1.test.", 1, outc);
        if (rl == DNS_NR_DROP && attach_by_worker("cm1.test.", &k) == 1) rl = ask_engine(&g_wctx, &g_cc, "www.cm1.test.", 1, outc);
        printf("  catalog member gone: an element in the heap index %d (of the store %d), in the attach table %d, answer %d (rcode %d)\n", hx != NULL, hx_stored, ae != NULL, rl,
               rl > 12 ? outc[3] & 0x0F : -1);
        CHECK_MSG(hx == NULL, "the zone of the store that the member hid is in the index of the heap directory (of the store: %d)", hx_stored);
        CHECK_MSG(rl > 12 && (outc[3] & 0x0F) == 0 && ((outc[6] << 8) | outc[7]) == 1, "cm1.test. is not answered from the store after its member left: %d", rl);
        for (int how = 0; how < 3; how++) {                                  /* the zone is in memory, only stored, only known */
            if (how == 1) {
                for (int w = 0; w < 500 && !stored_only("cm1.test."); w++) {
                    (void)dbreg_test_evict("default", "cm1.test.");
                    wait_retired();
                    usleep(10000);
                }
                CHECK(stored_only("cm1.test."));
            } else if (how == 2) {
                store_t *cst = db_store_handle();
                store_meta_t cm;
                memset(&cm, 0, sizeof(cm));
                cm.source_id = 170;
                cm.source = (uint16_t)store_view_id(cst, "default");
                CHECK(store_set_known(cst, (uint16_t)store_view_id(cst, "default"), "cm1.test", 8, &cm, NULL) == 0);
                CHECK(dbdir()->rec_get("default", "cm1.test.", &rc1) && rc1.state == STORE_STATE_KNOWN);
            }
            CHECK(cat && catcfg && rebuild_zone_db_snapshot(NULL, "default", cat, catcfg, one_member("cm1.test."), 1) != NULL);
            CHECK_MSG(!member_served("cm1.test."), "a catalog member took the name of a zone of the store (case %d)", how);
        }
        /* the view takes no zone of the database any more ("database none;"): what the store still has of it, in memory, stored or known, is in no member's way, and an attach of the old record
         * (the hot list of a start) does not take the name back */
        batch_begin(a[0], &e, 28, KDB_BATCH_DIFF);
        send_zone(a[0], &e, "cm1.test.", 4, 0, 170);
        batch_end(a[0], &e, &mainc, 28, 1, 0);
        CHECK(dbdir()->rec_get("default", "cm1.test.", &rc1) && rc1.state == STORE_STATE_STORED);
        static server_config_t cfgn;
        char confn[2048];
        snprintf(confn, sizeof(confn),
                 "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; store \"%s\"; store-mode %s; "
                 "store-threads 2; }; };\n"
                 "view \"default\" { match-clients { any; }; database none; zone \"static.test\" { type master; }; zone \"cat.test\" { type master; catalog-zone yes; }; };\n", sdir, mode);
        CHECK(parse_named_conf(confn, &cfgn) == 0);
        cfgn.generation = cfgc.generation + 1;
        for (int how = 0; how < 3; how++) {                                  /* in memory, only stored, only known */
            if (how == 1) {
                for (int w = 0; w < 500 && !stored_only("cm1.test."); w++) {
                    (void)dbreg_test_evict("default", "cm1.test.");
                    wait_retired();
                    usleep(10000);
                }
                CHECK(stored_only("cm1.test."));
            } else if (how == 2) {
                store_t *cst = db_store_handle();
                store_meta_t cm;
                memset(&cm, 0, sizeof(cm));
                cm.source_id = 170;
                cm.source = (uint16_t)store_view_id(cst, "default");
                CHECK(store_set_known(cst, (uint16_t)store_view_id(cst, "default"), "cm1.test", 8, &cm, NULL) == 0);
            } else {
                CHECK(dbreg_lookup_entry("default", "cm1.test.") != NULL);
            }
            atomic_store_explicit(&g_config_db.active, &cfgn, memory_order_release);
            CHECK(cat && catcfg && rebuild_zone_db_snapshot(NULL, "default", cat, catcfg, one_member("cm1.test."), 1) != NULL);
            CHECK_MSG(member_served("cm1.test."), "what the store has of a view without database zones is in the way of a catalog member (case %d)", how);
            if (how == 1) {
                dbdir_rec_t rn;
                zone_db_entry_t *ent = entry_from_store(db_store_handle(), "cm1.test.", 0);
                CHECK(ent != NULL && dbdir()->rec_get("default", "cm1.test.", &rn));
                if (ent) {
                    atomic_store_explicit(&ent->serial, rn.serial, memory_order_relaxed);
                    CHECK(dbreg_attach_store("default", "cm1.test.", &rn, ent, true, NULL, NULL) == DBREG_ATT_STARTED);
                }
                (void)snapshot_apply_db_delta();
                CHECK_MSG(member_served("cm1.test."), "the attach of an old record took the name from the catalog member of a view without database zones");
                for (int w = 0; w < 500 && dbreg_lookup_entry("default", "cm1.test."); w++) {
                    (void)dbreg_test_evict("default", "cm1.test.");
                    wait_retired();
                    usleep(10000);
                }
            }
            atomic_store_explicit(&g_config_db.active, &cfgc, memory_order_release);
            catalog_member_id_t *off = calloc(1, sizeof(*off));
            CHECK(off && cat && catcfg && rebuild_zone_db_snapshot(NULL, "default", cat, catcfg, off, 0) != NULL && !member_served("cm1.test."));
        }
        atomic_store(&g_catalog_skipped, 1);
        atomic_store(&g_catalog_recheck, false);
        CHECK(dbreg_delete("default", "cm1.test.", 170) == 1 && atomic_load(&g_catalog_recheck));
        atomic_store(&g_catalog_recheck, false);
        snapshot_apply_db_delta();
        wait_retired();
        s = acquire_retained_zone_snapshot();
        CHECK(zdir_find_exact(snapshot_find_view(s, "default"), "cm1.test.") == NULL);        /* (before the fix: an element that was retired) */
        release_zone_snapshot(s);
        CHECK(cat && catcfg && rebuild_zone_db_snapshot(NULL, "default", cat, catcfg, one_member("cm1.test."), 1) != NULL && member_served("cm1.test."));
        catalog_member_id_t *none = calloc(1, sizeof(*none));
        CHECK(none && cat && catcfg && rebuild_zone_db_snapshot(NULL, "default", cat, catcfg, none, 0) != NULL && !member_served("cm1.test."));
        /* a zone that comes while its view is hidden ("database none;" by a reconfiguration, the batch was on its way): not served, and memory-limit can take it out */
        atomic_store_explicit(&g_config_db.active, &cfgn, memory_order_release);
        rebuild_zone_db_from_config(&cfgn, false);
        batch_begin(a[0], &e, 29, KDB_BATCH_DIFF);
        send_zone(a[0], &e, "hid1.test.", 1, 0, 171);
        batch_end(a[0], &e, &mainc, 29, 1, 0);
        CHECK(dbreg_lookup_entry("default", "hid1.test.") != NULL);
        {
            zref_t zh;
            CHECK(!zref_of("hid1.test.", &zh));
        }
        for (int w = 0; w < 500 && dbreg_lookup_entry("default", "hid1.test."); w++) {
            (void)dbreg_test_evict("default", "hid1.test.");
            wait_retired();
            usleep(10000);
        }
        CHECK_MSG(dbreg_lookup_entry("default", "hid1.test.") == NULL, "a zone that came while its view was hidden cannot leave memory");
        atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
        rebuild_zone_db_from_config(&cfg, false);
        CHECK(dbreg_delete("default", "hid1.test.", 171) == 1);
        snapshot_apply_db_delta();
        wait_retired();
    }

    /* -- the first fill over the limit: the zone is in the store, and not kept in memory */
    {
        dbreg_cache_test_pause(true);                                        /* (the cache manager would take every zone out at once) */
        dbreg_cache_set_limit(1);
        batch_begin(a[0], &e, 25, KDB_BATCH_DIFF);
        send_zone(a[0], &e, "cold1.test.", 1, 0, 170);
        batch_end(a[0], &e, &mainc, 25, 1, 0);
        for (int w = 0; w < 3000; w++) {                                    /* (the install runs on a builder thread: the limit stays until the zone is in the store; 30 s, an ASan build on a loaded CI VM took more than 5) */
            if (dbdir()->rec_get("default", "cold1.test.", &rec) && rec.state == STORE_STATE_STORED && stored_only("cold1.test.")) break;      /* (the check below itself: the record can be STORED while the entry or its element is still there, flake row 54) */
            usleep(10000);
        }
        dbreg_cache_set_limit(0);
        dbreg_cache_test_pause(false);
        if (!stored_only("cold1.test.")) {                                   /* (what is left of the zone in memory, so that one failure names it) */
            zref_t zr1;
            const bool f1 = zref_of("cold1.test.", &zr1);
            printf("  cold1.test.: zref %d entry %p el %p zid %u zstate %d, lookup_entry %p, record %d state %d\n", (int)f1, f1 ? (void *)zr1.entry : NULL, f1 ? (void *)zr1.el : NULL,
                   f1 ? (unsigned)zr1.zid : 0u, f1 ? (int)zr1.zstate : -1, (void *)dbreg_lookup_entry("default", "cold1.test."), (int)dbdir()->rec_get("default", "cold1.test.", &rec), (int)rec.state);
        }
        CHECK(stored_only("cold1.test."));
        CHECK(dbdir()->rec_get("default", "cold1.test.", &rec) && rec.state == STORE_STATE_STORED && rec.serial == 1);
        CHECK(attach_by_worker("cold1.test.", &k) == 1 && in_memory("cold1.test."));
    }

    /* -- settings: the interned text is kept by id; a zone that is not in memory is answered (allow-query) from them, and the id is what its record names */
    {
        static const char stext[] = "allow-transfer { 127.0.0.1; };";
        batch_begin(a[0], &e, 26, KDB_BATCH_DIFF);
        zone_image_t *simg = zone_img("set1.test.", 1);
        zi_zone_msgs(&e, 0, "set1.test.", 180, 1, simg, 0, stext, NULL, 0, 9);
        zone_image_free(simg);
        ch_send(a[0], &e);
        batch_end(a[0], &e, &mainc, 26, 1, 0);
        CHECK(in_memory("set1.test."));
        CHECK(dbdir()->rec_get("default", "set1.test.", &rec) && rec.settings != 0);
        zone_ext_shared_t *sh = dbdir()->settings(rec.settings);
        CHECK(sh && sh->ext.allow_transfer_count == 1);
        CHECK(evict_zone("set1.test."));
        zref_t z;
        CHECK(zref_of("set1.test.", &z) && z.entry == NULL && z.settings == rec.settings);
        rcu_aux_read_lock();
        zone_ext_shared_t *zs = zref_settings(&z);
        CHECK(zs == sh && zs->ext.allow_transfer_count == 1);
        rcu_aux_read_unlock();
        CHECK(attach_by_worker("set1.test.", &k) == 1);
        zref_t z2;
        CHECK(zref_of("set1.test.", &z2) && z2.entry);
        const zone_config_t *dc = atomic_load(&z2.entry->dbcfg);
        CHECK(dc && dc->ext_shared && dc->ext && dc->ext->allow_transfer_count == 1);                    /* (the entry of the attach has the zone's settings) */
        CHECK(dbdir()->settings_id(sh) == rec.settings);                                       /* (one id per text) */
    }

    /* -- the cost of the validation grows with the image (O(size)): a zone of 20000 addresses, attached three times */
    {
        batch_begin(a[0], &e, 4, KDB_BATCH_DIFF);
        send_big_zone(a[0], &e, "big.test.", 1, 200, 20000);
        batch_end(a[0], &e, &mainc, 4, 1, 0);
        CHECK(in_memory("big.test."));
        dbdir_rec_t br;
        CHECK(dbdir()->rec_get("default", "big.test.", &br) && br.state == STORE_STATE_STORED);
        CHECK(evict_zone("big.test.") && stored_only("big.test."));
        db_store_counters(&c0);
        int okc = 0;
        for (int i = 0; i < 3; i++) {
            okc += attach_by_worker("big.test.", &k) == 1;
            CHECK(evict_zone("big.test."));
        }
        db_store_counters(&c1);
        CHECK(okc == 3 && c1.validated == c0.validated + 3);
        store_zone_t zi;
        store_read_lock();
        uint32_t zid = store_find(st, (uint16_t)store_view_id(st, "default"), "big.test", 8);
        CHECK(zid != STORE_NONE && store_zone_get(st, zid, &zi) == 0);
        store_read_unlock();
        printf("  zone_image_validate() of a zone of 20000 addresses: %u bytes, %.2f ms each (%.1f ns/byte)\n", (unsigned)zi.img_len,
               (double)(c1.validate_ns - c0.validate_ns) / 3.0 / 1e6, (double)(c1.validate_ns - c0.validate_ns) / 3.0 / (double)(zi.img_len ? zi.img_len : 1));
    }

    /* -- a zone the database deletes is deleted from the store and its element */
    batch_begin(a[0], &e, 3, KDB_BATCH_DIFF);
    kdb_enc_begin(&e, KDB_T_ZONE_DELETE);
    kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, "a5.test."); kdb_enc_i64(&e, 3, 105);
    kdb_enc_end(&e);
    ch_send(a[0], &e);
    CHECK(ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_ZONE_RESULT && m.u.zone_result.status == KDB_ST_DELETED);
    batch_end(a[0], &e, &mainc, 3, 0, 1);
    {
        zref_t z;
        CHECK(!zref_of("a5.test.", &z));
        CHECK(dbreg_lookup_entry("default", "a5.test.") == NULL);
        store_read_lock();
        CHECK(store_find(st, (uint16_t)store_view_id(st, "default"), "a5.test", 7) == STORE_NONE);
        store_read_unlock();
    }
    {
        store_check_report_t rep;
        CHECK(store_check(st, &rep) == 0);
        if (rep.errors) printf("  store_check: %s\n", rep.first_error);
    }

    /* -- the attach table grows and shrinks while readers look zones up (TSan, ASan): 1500 zones, then they leave memory */
    {
        enum { GZ = 1500 };
        pthread_t rt[3];
        atomic_store(&g_rd_stop, false);
        atomic_store(&g_gr_found, 0);
        atomic_store(&g_gr_bad, 0);
        for (int i = 0; i < 3; i++) CHECK(pthread_create(&rt[i], NULL, grow_reader_thread, (void *)(uintptr_t)GZ) == 0);
        batch_begin(a[0], &e, 30, KDB_BATCH_DIFF);
        for (int i = 0; i < GZ; i++) {
            char zn[64];
            snprintf(zn, sizeof(zn), "g%d.grow.test.", i);
            send_zone(a[0], &e, zn, 1, 0, 1000 + i);
        }
        batch_end(a[0], &e, &mainc, 30, GZ, 0);
        CHECK(dbdir()->attach_count() >= GZ);
        int gone = 0;
        for (int i = 0; i < GZ; i += 3) {
            char zn[64];
            snprintf(zn, sizeof(zn), "g%d.grow.test.", i);
            if (dbreg_test_evict("default", zn)) gone++;
        }
        CHECK(gone > GZ / 4);
        wait_retired();
        usleep(100000);
        atomic_store(&g_rd_stop, true);
        for (int i = 0; i < 3; i++) pthread_join(rt[i], NULL);
        printf("  attach table: %llu lookups of zones in memory, %llu wrong; %d zones left memory\n", (unsigned long long)atomic_load(&g_gr_found), (unsigned long long)atomic_load(&g_gr_bad), gone);
        CHECK(atomic_load(&g_gr_found) > 0 && atomic_load(&g_gr_bad) == 0);
    }

    /* -- a reader of a zone that is taken out of memory and attached again, over and over */
    {
        pthread_t rt;
        atomic_store(&g_rd_stop, false);
        atomic_store(&g_rd_ok, 0);
        atomic_store(&g_rd_gone, 0);
        atomic_store(&g_rd_bad, 0);
        CHECK(pthread_create(&rt, NULL, reader_thread, (void *)(uintptr_t)"www.a6.test.") == 0);
        int cycles = 0;
        for (int i = 0; i < 60; i++) {
            if (!dbreg_test_evict_default("a6.test.")) {
                usleep(5000);
                continue;
            }
            usleep(2000);
            for (int w = 0; w < 400 && !in_memory("a6.test."); w++) {
                if (w % 100 == 0) {
                    drain_wakes();
                    (void)attach_request("a6.test.");
                }
                usleep(1000);
            }
            if (in_memory("a6.test.")) cycles++;
            wait_retired();
        }
        atomic_store(&g_rd_stop, true);
        pthread_join(rt, NULL);
        db_store_counters(&c1);
        printf("  reader: %llu answers, %llu while the zone was out of memory, %llu not understood, %d cycles; attach ok %llu stale %llu missing %llu damaged %llu fallback %llu resident %llu busy %llu\n",
               (unsigned long long)atomic_load(&g_rd_ok), (unsigned long long)atomic_load(&g_rd_gone), (unsigned long long)atomic_load(&g_rd_bad), cycles, (unsigned long long)c1.attach_ok,
               (unsigned long long)c1.attach_stale, (unsigned long long)c1.attach_missing, (unsigned long long)c1.attach_damaged, (unsigned long long)c1.attach_fallback,
               (unsigned long long)c1.attach_resident, (unsigned long long)c1.attach_busy);
        CHECK(cycles >= 20 && atomic_load(&g_rd_ok) > 0 && atomic_load(&g_rd_bad) == 0);
    }
    wait_retired();
    zone_retire_process(true);
    CHECK(zone_bytes_underflows() == 0);


    /* ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ */
    /* the fixes of the review of S3 + S4 (the legacy stream): M3, L6, M4, L3, L4, L5, L9                                                                                                   */
    /* ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ */
    {
        dbdir_rec_t rr;

        /* -- M3: the table of attached zones has no room when the version a fetch brings is committed.  The zone is not registered, the entry that the install made belongs to the caller alone, and nothing
         *    in the registry points at it (before: the element held the entry the caller then freed).  A later install works. */
        batch_begin(a[0], &e, 40, KDB_BATCH_DIFF);
        send_zone(a[0], &e, "r3.test.", 1, 0, 301);
        batch_end(a[0], &e, &mainc, 40, 1, 0);
        CHECK(in_memory("r3.test."));
        CHECK(damage_record(sdir, "r3.test."));
        CHECK(evict_zone("r3.test."));
        CHECK(attach_by_worker("r3.test.", &k) == 0 && k.retry);               /* (the record is damaged: the zone is fetched) */
        CHECK(ch_next(&fetchc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, "r3.test.") == 0);
        db_store_test_attach_reserve_fail = 1;
        send_zone(f[0], &e, "r3.test.", 2, m.u.fetch_req.request_id, 301);
        CHECK(wake_for("r3.test.", &k, 5000));
        CHECK(db_store_test_attach_reserve_fail == 0);                         /* (the commit asked for the room, and was refused) */
        CHECK(!in_memory("r3.test."));
        CHECK(dbreg_lookup_entry("default", "r3.test.") == NULL);              /* (a dangling entry would be found here) */
        batch_begin(a[0], &e, 41, KDB_BATCH_DIFF);                             /* (the loader sends it again: the table has room) */
        send_zone(a[0], &e, "r3.test.", 3, 0, 301);
        batch_end(a[0], &e, &mainc, 41, 1, 0);
        CHECK(in_memory("r3.test."));
        {
            uint8_t out[1232];
            int rl = ask_engine(&g_wctx, &g_cc, "www.r3.test.", 1, out);
            CHECK(rl > 12 && (out[3] & 0x0F) == 0 && ((out[6] << 8) | out[7]) == 1);
        }

        /* -- L6: a domain that is renamed in the database: the zone of the old name is gone from the store, the attach table and the registry (before: the store alone lost it, and the element stayed, counted) */
        batch_begin(a[0], &e, 42, KDB_BATCH_DIFF);
        send_zone(a[0], &e, "r6.test.", 1, 0, 306);
        batch_end(a[0], &e, &mainc, 42, 1, 0);
        CHECK(in_memory("r6.test."));
        const size_t att0 = dbdir()->attach_count();
        batch_begin(a[0], &e, 43, KDB_BATCH_DIFF);
        send_zone(a[0], &e, "r6b.test.", 1, 0, 306);
        batch_end(a[0], &e, &mainc, 43, 1, 0);
        CHECK(in_memory("r6b.test.") && !in_memory("r6.test."));
        CHECK(dbreg_lookup_entry("default", "r6.test.") == NULL);
        CHECK(dbdir()->attach_count() == att0);                                /* (one zone in, one out) */
        CHECK(!dbdir()->rec_get("default", "r6.test.", &rr) && dbdir()->rec_get("default", "r6b.test.", &rr) && rr.source_id == 306);

        /* -- M4: the control commands find a zone of the store: in memory (the entry is held for the command) and not (the record) */
        {
            zone_db_snapshot_t *sn = acquire_retained_zone_snapshot();
            bool held = false;
            zone_db_entry_t *ce = dbreg_ctl_entry(sn, "default", "r6b.test.", &held);
            CHECK(ce != NULL && held && domain_names_match_ci(ce->domain, "r6b.test."));
            if (ce && held) xfr_entry_release(ce);
            CHECK(dbreg_snapshot_entry(sn, "default", "r6b.test.") == NULL);      /* (the heap directory does not have it: the reason for dbreg_ctl_entry()) */
            CHECK(evict_zone("r6b.test."));
            ce = dbreg_ctl_entry(sn, "default", "r6b.test.", &held);
            CHECK(ce == NULL && !held);
            dbreg_info_t inf[2];
            CHECK(dbreg_find_info("default", "r6b.test.", inf, 2) == 1 && !inf[0].has_entry && inf[0].store_state == 1 && inf[0].source_id == 306);
            release_zone_snapshot(sn);
            CHECK(attach_by_worker("r6b.test.", &k) == 1);
        }

        /* -- L10: a view that shares a zone of the store by in-view reaches it through its ivdb: the lookup of the glue refresh finds the zone (the heap directory's zdir_find_exact() has none of them) */
        {
            view_snapshot_t v2;
            memset(&v2, 0, sizeof(v2));
            v2.name = (char *)"v2";
            rcu_aux_read_lock();
            zone_db_snapshot_t *sn = acquire_zone_snapshot();
            view_snapshot_t *dv = snapshot_find_view(sn, "default");
            CHECK(dv != NULL && view_ivdb_alloc(&v2, 1) && view_ivdb_add(&v2, "r6b.test.", dv));
            CHECK(zdir_find_exact(&v2, "r6b.test.") == NULL);
            zone_db_entry_t *se = glue_shared_entry(&v2, dv, "r6b.test.");
            CHECK(se != NULL && strcmp(se->view_name, "default") == 0);
            CHECK(glue_shared_entry(&v2, dv, "r3.test.") == NULL);              /* (a name the view does not share) */
            view_ivdb_free(&v2);
            rcu_aux_read_unlock();
        }

        /* -- L3: the NOTIFY of a zone whose name server is in a zone of the store that is not in memory: no attach on the control thread; the zone is asked for in the background, and the NOTIFY waits and
         *    is made again.  A zone that is known without a body gets a request for its body (before: the zone that was stored was attached on the spot, the one that was known was left alone). */
        g_nsa_n = g_nsf_n = 0;
        g_query_bg_attach = rec_bg_attach;
        g_query_bg_fetch = rec_bg_fetch;
        batch_begin(a[0], &e, 44, KDB_BATCH_DIFF);
        send_zone(a[0], &e, "sib3.test.", 1, 0, 313);
        g_zone_ns = "ns1.sib3.test.";
        send_zone(a[0], &e, "n3.test.", 1, 0, 314);
        g_zone_ns = NULL;
        batch_end(a[0], &e, &mainc, 44, 2, 0);
        CHECK(in_memory("sib3.test.") && in_memory("n3.test."));
        CHECK(evict_zone("sib3.test.") && stored_only("sib3.test."));
        {
            zone_db_snapshot_t *sn = acquire_retained_zone_snapshot();
            bool held = false;
            zone_db_entry_t *ne = dbreg_ctl_entry(sn, "default", "n3.test.", &held);
            CHECK(ne != NULL);
            CHECK(notify_wait_count(false) == 0);
            if (ne) send_notify_to_all(ne);
            CHECK(stored_only("sib3.test."));                                  /* (not attached by the control thread) */
            CHECK(g_nsa_n == 1 && strcmp(g_nsa_zone, "sib3.test.") == 0 && g_nsf_n == 0);
            CHECK(notify_wait_count(false) == 1);                             /* (the NOTIFY waits for the zone) */
            if (ne && held) xfr_entry_release(ne);
            release_zone_snapshot(sn);
        }
        CHECK(attach_by_worker("sib3.test.", &k) == 1);                        /* (a store thread brought it in) */
        (void)notify_wait_count(true);                                         /* (the wait is over) */
        {
            char wv[64], wz[256];
            CHECK(notify_wait_pop(wv, sizeof(wv), wz, sizeof(wz)) && strcmp(wv, "default") == 0 && strcmp(wz, "n3.test.") == 0);
            notify_zone_by_name(wv, wz);                                       /* (what the control thread does with it) */
            CHECK(notify_wait_count(false) == 0 && g_nsa_n == 1);              /* (the address is there: the NOTIFY is made, nothing waits any more) */
        }
        /* a name server in a zone that is known and has no body: its body is asked for */
        {
            store_meta_t km;
            memset(&km, 0, sizeof(km));
            km.source_id = 315;
            km.source = (uint16_t)store_view_id(st, "default");
            CHECK(store_set_known(st, (uint16_t)store_view_id(st, "default"), "sib4.test", 9, &km, NULL) == 0);
            batch_begin(a[0], &e, 45, KDB_BATCH_DIFF);
            g_zone_ns = "ns1.sib4.test.";
            send_zone(a[0], &e, "n4.test.", 1, 0, 316);
            g_zone_ns = NULL;
            batch_end(a[0], &e, &mainc, 45, 1, 0);
            zone_db_snapshot_t *sn = acquire_retained_zone_snapshot();
            bool held = false;
            zone_db_entry_t *ne = dbreg_ctl_entry(sn, "default", "n4.test.", &held);
            CHECK(ne != NULL);
            if (ne) send_notify_to_all(ne);
            CHECK(g_nsf_n == 1 && strcmp(g_nsf_zone, "sib4.test.") == 0 && notify_wait_count(false) == 1);
            if (ne && held) xfr_entry_release(ne);
            release_zone_snapshot(sn);
            (void)notify_wait_count(true);
            char wv[64], wz[256];
            while (notify_wait_pop(wv, sizeof(wv), wz, sizeof(wz))) notify_wait_drop(wv, wz);          /* (the wait ends: a few tries, then the NOTIFY goes with what is known) */
            CHECK(notify_wait_count(false) == 0);
        }

        /* -- L4: the zone whose NOTIFY was queued is detached before the control thread looks at it: the zone is asked for and the NOTIFY waits (before: the zone was found, had no entry, and the NOTIFY was dropped) */
        g_nsa_n = 0;
        CHECK(evict_zone("n3.test.") && stored_only("n3.test."));
        notify_zone_by_name("default", "n3.test.");
        CHECK(g_nsa_n == 1 && strcmp(g_nsa_zone, "n3.test.") == 0 && notify_wait_count(false) == 1);
        CHECK(attach_by_worker("n3.test.", &k) == 1);
        (void)notify_wait_count(true);
        {
            char wv[64], wz[256];
            CHECK(notify_wait_pop(wv, sizeof(wv), wz, sizeof(wz)));
            notify_zone_by_name(wv, wz);
            CHECK(notify_wait_count(false) == 0);
        }
        /* -- the timing of the NOTIFY of a zone whose two name servers are in two zones of the store that come into memory one after the other (a slow attach, made exact: the hook only records the request and the test attaches
         *    when it wants).  What is known is sent at once; the zone that is missing is waited for, and the next look sends to the missing address only; a look that finds nothing new sends nothing; a request that nobody popped
         *    (another change) notifies everybody again; the wait is bounded, and the NOTIFY that is sent when it ends does not repeat the ones that are done. */
        {
            const int ipc0 = g_notify_ipc[0], ipc1 = g_notify_ipc[1];
            CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, g_notify_ipc) == 0);
            int dst[8], nd;
            char wv[64], wz[256];
            int tries = 0;
            g_nsa_n = 0;
            batch_begin(a[0], &e, 46, KDB_BATCH_DIFF);
            send_zone(a[0], &e, "s5a.test.", 1, 0, 320);                      /* www.s5a.test. = 192.0.2.81 */
            send_zone(a[0], &e, "s5b.test.", 2, 0, 321);                      /* www.s5b.test. = 192.0.2.82 */
            g_zone_ns = "www.s5a.test.";
            g_zone_ns2 = "www.s5b.test.";
            send_zone(a[0], &e, "n5.test.", 1, 0, 322);
            g_zone_ns = g_zone_ns2 = NULL;
            batch_end(a[0], &e, &mainc, 46, 3, 0);
            CHECK(in_memory("n5.test."));
            CHECK(evict_zone("s5a.test.") && evict_zone("s5b.test.") && stored_only("s5a.test.") && stored_only("s5b.test."));
            (void)nt_take(dst, 8);
            zone_db_snapshot_t *sn = acquire_retained_zone_snapshot();
            bool held = false;
            zone_db_entry_t *ne = dbreg_ctl_entry(sn, "default", "n5.test.", &held);
            CHECK(ne != NULL);
            if (ne) {
                /* neither address is known: nothing is sent, both zones are asked for, the NOTIFY waits */
                send_notify_to_all(ne);
                CHECK(nt_take(dst, 8) == 0 && g_nsa_n == 2 && stored_only("s5a.test.") && stored_only("s5b.test."));
                CHECK(notify_wait_count(false) == 1 && notify_wait_done("default", "n5.test.", &tries) == 0 && tries == 1);
                /* s5a comes into memory (s5b is still on its way): the look sends to 192.0.2.81 only, and waits for the other */
                CHECK(attach_by_worker("s5a.test.", &k) == 1);
                (void)notify_wait_count(true);
                CHECK(notify_wait_pop(wv, sizeof(wv), wz, sizeof(wz)));
                notify_zone_by_name(wv, wz);
                nd = nt_take(dst, 8);
                CHECK(nd == 1 && dst[0] == 81);
                CHECK(notify_wait_count(false) == 1 && notify_wait_done("default", "n5.test.", &tries) == 1 && tries == 2);
                /* a look that finds nothing new (the attach is slow): nothing is sent, the one that is done is not sent again */
                (void)notify_wait_count(true);
                CHECK(notify_wait_pop(wv, sizeof(wv), wz, sizeof(wz)));
                notify_zone_by_name(wv, wz);
                CHECK(nt_take(dst, 8) == 0 && notify_wait_count(false) == 1 && notify_wait_done("default", "n5.test.", &tries) == 1 && tries == 3);
                /* s5b comes into memory: the next look sends to 192.0.2.82 only and the wait is over */
                CHECK(attach_by_worker("s5b.test.", &k) == 1);
                (void)notify_wait_count(true);
                CHECK(notify_wait_pop(wv, sizeof(wv), wz, sizeof(wz)));
                notify_zone_by_name(wv, wz);
                nd = nt_take(dst, 8);
                CHECK(nd == 1 && dst[0] == 82 && notify_wait_count(false) == 0);
                /* a request that nobody popped (the zone changed again, karictl notify) is a round of its own: both addresses */
                send_notify_to_all(ne);
                nd = nt_take(dst, 8);
                CHECK(nd == 2 && ((dst[0] == 81 && dst[1] == 82) || (dst[0] == 82 && dst[1] == 81)) && notify_wait_count(false) == 0);

                /* s5b goes out of memory again: 192.0.2.81 now, the wait for the other; a fresh request in the middle of the wait starts the round again (81 again, the tries from one) */
                CHECK(evict_zone("s5b.test.") && stored_only("s5b.test."));
                send_notify_to_all(ne);
                nd = nt_take(dst, 8);
                CHECK(nd == 1 && dst[0] == 81 && notify_wait_count(false) == 1);
                for (int i = 0; i < 2; i++) {
                    (void)notify_wait_count(true);
                    CHECK(notify_wait_pop(wv, sizeof(wv), wz, sizeof(wz)));
                    notify_zone_by_name(wv, wz);
                }
                CHECK(nt_take(dst, 8) == 0 && notify_wait_done("default", "n5.test.", &tries) == 1 && tries == 3);
                send_notify_to_all(ne);
                nd = nt_take(dst, 8);
                CHECK(nd == 1 && dst[0] == 81 && notify_wait_done("default", "n5.test.", &tries) == 1 && tries == 1);

                /* the zone never comes: a bounded number of looks (the first look made one try, 12 more looks use the rest: 12 tries), none of them repeats 192.0.2.81, and the wait ends */
                int looks = 0, again = 0;
                while (notify_wait_count(false) > 0 && looks < 40) {
                    (void)notify_wait_count(true);
                    if (!notify_wait_pop(wv, sizeof(wv), wz, sizeof(wz))) break;
                    notify_zone_by_name(wv, wz);
                    again += nt_take(dst, 8);
                    looks++;
                }
                CHECK(notify_wait_count(false) == 0 && looks == 12 && again == 0);
                CHECK(notify_wait_done("default", "n5.test.", &tries) == -1);
                CHECK(attach_by_worker("s5b.test.", &k) == 1);
                send_notify_to_all(ne);                                           /* (the next change of the zone: both again, nothing waits) */
                CHECK(nt_take(dst, 8) == 2 && notify_wait_count(false) == 0);
            }
            if (ne && held) xfr_entry_release(ne);
            release_zone_snapshot(sn);
            close(g_notify_ipc[0]);
            close(g_notify_ipc[1]);
            g_notify_ipc[0] = ipc0;
            g_notify_ipc[1] = ipc1;
        }
        /* -- (L5 of the review of S5 + S6) a NOTIFY that cannot be made (the key does not fit, no memory) is not done: the next look of the round sends it (before: it was marked done before it was sent, and never sent) */
        {
            const int ipc0 = g_notify_ipc[0], ipc1 = g_notify_ipc[1];
            CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, g_notify_ipc) == 0);
            int dst[8], nd;
            char wv[64], wz[256];
            int tries = 0;
            g_nsa_n = 0;
            batch_begin(a[0], &e, 47, KDB_BATCH_DIFF);
            send_zone(a[0], &e, "s6a.test.", 1, 0, 330);                      /* www.s6a.test. = 192.0.2.81 */
            send_zone(a[0], &e, "s6b.test.", 2, 0, 331);                      /* www.s6b.test. = 192.0.2.82 */
            g_zone_ns = "www.s6a.test.";
            g_zone_ns2 = "www.s6b.test.";
            send_zone(a[0], &e, "n6.test.", 1, 0, 332);
            g_zone_ns = g_zone_ns2 = NULL;
            batch_end(a[0], &e, &mainc, 47, 3, 0);
            CHECK(in_memory("n6.test."));
            CHECK(evict_zone("s6a.test.") && evict_zone("s6b.test.") && stored_only("s6a.test.") && stored_only("s6b.test."));
            (void)nt_take(dst, 8);
            zone_db_snapshot_t *sn = acquire_retained_zone_snapshot();
            bool held = false;
            zone_db_entry_t *ne = dbreg_ctl_entry(sn, "default", "n6.test.", &held);
            CHECK(ne != NULL);
            if (ne) {
                send_notify_to_all(ne);                                       /* (neither address is known: the NOTIFY waits) */
                CHECK(nt_take(dst, 8) == 0 && notify_wait_count(false) == 1);
                CHECK(attach_by_worker("s6a.test.", &k) == 1);
                g_notify_test_fail = 1;                                       /* (the NOTIFY to 192.0.2.81 cannot be made) */
                (void)notify_wait_count(true);
                CHECK(notify_wait_pop(wv, sizeof(wv), wz, sizeof(wz)));
                notify_zone_by_name(wv, wz);
                CHECK(g_notify_test_fail == 0 && nt_take(dst, 8) == 0);
                CHECK(notify_wait_count(false) == 1 && notify_wait_done("default", "n6.test.", &tries) == 0);          /* (not done) */
                (void)notify_wait_count(true);
                CHECK(notify_wait_pop(wv, sizeof(wv), wz, sizeof(wz)));
                notify_zone_by_name(wv, wz);                                  /* (the next look sends it) */
                nd = nt_take(dst, 8);
                CHECK(nd == 1 && dst[0] == 81 && notify_wait_done("default", "n6.test.", &tries) == 1);
                notify_wait_drop("default", "n6.test.");
                CHECK(notify_wait_count(false) == 0);
            }
            g_notify_test_fail = 0;
            if (ne && held) xfr_entry_release(ne);
            release_zone_snapshot(sn);
            close(g_notify_ipc[0]);
            close(g_notify_ipc[1]);
            g_notify_ipc[0] = ipc0;
            g_notify_ipc[1] = ipc1;
        }
        g_query_bg_attach = no_bg_fetch;
        g_query_bg_fetch = no_bg_fetch;
    }

    /* -- L5: a walk of the attach table that sees the table made again starts again, and sees every zone (before: the position was a position in the old table; when the new one is smaller, the zones that were
     *    not seen yet were never seen: the walk ended at once) */
    {
        enum { NFAKE = 300, NBIG = 6000, NGROW = 40000, BASEZID = 4000000 };
        static zdir_elem_t *fakes[NFAKE + NBIG + NGROW];
        for (int i = 0; i < NFAKE + NBIG + NGROW; i++) {
            fakes[i] = calloc(1, sizeof(zdir_elem_t) + 16);
            fakes[i]->zid = (uint32_t)(BASEZID + i);
        }
        for (int i = NFAKE; i < NFAKE + NBIG; i++) CHECK(dbdir()->attach_put(fakes[i]));        /* (the table grows for thousands of zones ...) */
        for (int i = NFAKE; i < NFAKE + NBIG; i++) dbdir()->attach_remove(fakes[i]);            /* (... and they go: few are left, and the tombstones) */
        for (int i = 0; i < NFAKE; i++) CHECK(dbdir()->attach_put(fakes[i]));
        static int seen[NFAKE];
        memset(seen, 0, sizeof(seen));
        g_walk_ud.seen = seen;
        g_walk_ud.nseen = NFAKE;
        g_walk_ud.base = BASEZID;
        g_walk_ud.calls = 0;
        g_walk_ud.grow = fakes + NFAKE + NBIG;
        g_walk_ud.ngrow = NGROW;
        g_attach_walk_between = walk_grow_hook;
        rcu_aux_read_lock();
        CHECK(attach_walk(walk_fn, walk_reset, &g_walk_ud));
        rcu_aux_read_unlock();
        g_attach_walk_between = NULL;
        int missed = 0;
        for (int i = 0; i < NFAKE; i++) missed += seen[i] == 0;
        CHECK(g_walk_ud.grown && g_walk_ud.grew);                          /* (the table did grow in the middle of the walk) */
        CHECK(missed == 0);
        /* the walk of the glue (the control thread used to make it, the glue thread does now) is the same walk: a table made again in the middle of it starts it again, and what it had collected is given back */
        g_walk_ud.calls = 0;
        g_walk_ud.grown = g_walk_ud.grew = false;
        g_attach_walk_between = walk_grow_hook;
        zone_glue_refresh_dependents(true);
        g_attach_walk_between = NULL;
        CHECK(g_walk_ud.grown);
        for (int i = 0; i < NFAKE + NBIG + NGROW; i++) {
            dbdir()->attach_remove(fakes[i]);
            free(fakes[i]);
        }
    }

    /* -- L9: a cell of the store that is being written does not make the registry wait: the lookup under the registry's lock never sleeps (before: up to half a second with the lock held) */
    {
        dbdir_rec_t rr;
        CHECK(evict_zone("r6b.test.") && stored_only("r6b.test."));
        CHECK(dbdir()->rec_get("default", "r6b.test.", &rr));
        store_t *zs = db_store_handle();                                      /* (the tables are private memory since 0.7: the cell is changed there, not in zc.1) */
        const uint64_t cell = (uint64_t)rr.zid * 64 + 56, w7 = store_test_peek(zs, 1, cell) & 0xffffffffull;
        store_test_poke(zs, 1, cell, w7 | (1ull << 32));                     /* (the sequence counter of the cell: odd while a writer is in it) */
        /* the shortest of some tries: one that sleeps in the lock takes half a second each time, one that only lost the CPU does not (dbreg_zone_version() looks the record up with the registry's lock held) */
        int64_t nb_ms = INT64_MAX, lk_ms = INT64_MAX;
        int64_t zsid;
        uint32_t zsr;
        for (int i = 0; i < 50 && (nb_ms >= 100 || lk_ms >= 100); i++) {
            dbdir_rec_t r2;
            const int64_t t0 = mono_ms();
            CHECK(dbdir()->rec_get_nb("default", "r6b.test.", &r2) == -1);
            const int64_t t1 = mono_ms();
            CHECK(!dbreg_zone_version("default", "r6b.test.", &zsid, &zsr));   /* (the cell is busy the whole time: not known, and the lookup gives up) */
            const int64_t t2 = mono_ms();
            if (t1 - t0 < nb_ms) nb_ms = t1 - t0;
            if (t2 - t1 < lk_ms) lk_ms = t2 - t1;
        }
        CHECK_MSG(nb_ms < 100 && lk_ms < 100, "a lookup of a cell that is being written took %lld ms, one with the registry's lock %lld ms (the shortest of 50)", (long long)nb_ms, (long long)lk_ms);
        store_test_poke(zs, 1, cell, w7);
        CHECK(dbreg_zone_version("default", "r6b.test.", &zsid, &zsr) && zsid == 306);
    }

    /* -- W. 0.7 fix 7: the worker attaches a zone whose image is in the page cache, and answers at once.  MAP mode: no wait, no store thread in the answer, the registration follows;
     *    COPY mode (and an image that is not in the page cache): the query parks and a store thread attaches, as before. */
    {
        const bool map = strcmp(mode, "map") == 0;
        static wk_t wk;
        atomic_store(&db_store_test_resident, map);                /* (mincore() reports the pages that were written through a file descriptor as resident only on some file systems: UFS yes, ZFS no; the test is of the worker's attach, not of the file system) */
        const dbdir_ops_t *ops = dbdir();
        enum { NWQ = 8 };
        batch_begin(a[0], &e, 89, KDB_BATCH_DIFF);
        for (int i = 0; i < NWQ; i++) {
            char wn[24];
            snprintf(wn, sizeof(wn), "wq%d.test.", i);
            send_zone(a[0], &e, wn, (uint32_t)(i + 1), 0, 7000 + i);
        }
        batch_end(a[0], &e, &mainc, 89, NWQ, 0);
        for (int i = 0; i < NWQ; i++) {
            char wn[24];
            snprintf(wn, sizeof(wn), "wq%d.test.", i);
            warm_zone(wn);
        }
        wk_init(&wk);
        db_store_counters_t w0, w1;
        uint8_t ref[1232], got[1232];
        int rlen = 0, glen = 0;
        CHECK(in_memory("wq3.test."));
        wk_send(&wk, "wq3.test.", 6);
        rlen = wk_get(&wk, ref);
        CHECK(rlen > 12 && (ref[3] & 0x0F) == 0 && wk.table.nwait == 0);              /* (the answer of a zone in memory) */

        /* W1: a stored zone, nothing else in the way */
        CHECK(evict_zone("wq3.test.") && stored_only("wq3.test."));
        drain_wakes();
        db_store_counters(&w0);
        wk_send(&wk, "wq3.test.", 6);
        if (map) {
            glen = wk_get(&wk, got);
            CHECK(wk.table.nwait == 0 && glen == rlen && memcmp(got + 2, ref + 2, (size_t)rlen - 2) == 0);          /* (answered by the worker that looked: nothing parked, the same bytes) */
            { db_store_counters_t d; db_store_counters(&d); printf("  W1: ok %llu cold %llu over %llu claim %llu fail %llu decline %llu full %llu\n", (unsigned long long)d.wa_ok, (unsigned long long)d.wa_cold, (unsigned long long)d.wa_over, (unsigned long long)d.wa_claim, (unsigned long long)d.wa_fail, (unsigned long long)d.wa_decline, (unsigned long long)d.wa_full); }
            db_store_counters(&w1);
            CHECK(w1.wa_ok == w0.wa_ok + 1 && w1.wa_cold == w0.wa_cold && w1.wa_fail == w0.wa_fail);
            CHECK(in_memory("wq3.test."));                                              /* (staged, or registered already) */
            zref_t z;
            CHECK(zref_of("wq3.test.", &z) && z.entry && z.el && zdir_serial(z.el) == 4);
            bool reg = false;
            for (int t = 0; t < 2500 && !reg; t++) {                                   /* (a store thread registers it: the registry has the zone, the attach table has the element) */
                db_store_counters(&w1);                                                /* (the counters are bumped after the zone is visible: wait for them in the same loop) */
                reg = zref_of("wq3.test.", &z) && z.el && dbreg_lookup_entry("default", "wq3.test.") == z.entry && dbdir()->attach_get(z.zid) == z.el
                      && w1.wa_adopted == w0.wa_adopted + 1 && w1.attach_ok == w0.attach_ok + 1;
                if (!reg) usleep(2000);
            }
            CHECK(reg);
            db_store_counters(&w1);
            CHECK(w1.wa_adopted == w0.wa_adopted + 1 && w1.attach_ok == w0.attach_ok + 1 && w1.wa_lost == w0.wa_lost);
            CHECK(!ch_next(&fetchc, &m, 100));                                         /* (the loader was not asked) */
            CHECK(park_att_claim(0, z.zid, 5) == 1 && park_att_leave(0, z.zid, 5));   /* (the claim of the zone was taken: it is free) */
            wk_send(&wk, "wq3.test.", 6);
            CHECK(wk_get(&wk, got) == rlen && memcmp(got + 2, ref + 2, (size_t)rlen - 2) == 0 && wk.table.nwait == 0);       /* (and the registered zone answers the same) */
        } else {
            CHECK(wk.w.n_tx == 0 && wk.table.nwait == 1);                              /* (COPY: the query parks, a store thread attaches) */
            CHECK(wk_wait_answer(&wk, got, &glen, 5000) && glen == rlen && memcmp(got + 2, ref + 2, (size_t)rlen - 2) == 0);
            db_store_counters(&w1);
            CHECK(w1.wa_ok == w0.wa_ok && w1.wa_cold == w0.wa_cold && w1.attach_ok == w0.attach_ok + 1);        /* (no worker attach was tried: the mode has no page cache to ask) */
        }

        if (map) {
            /* W2: the image is not in the page cache: nothing is done on the worker, the query parks and a store thread attaches */
            CHECK(evict_zone("wq4.test.") && stored_only("wq4.test."));
            drain_wakes();
            db_store_counters(&w0);
            atomic_store(&db_store_test_not_resident, true);
            wk_send(&wk, "wq4.test.", 6);
            atomic_store(&db_store_test_not_resident, false);
            CHECK(wk.w.n_tx == 0 && wk.table.nwait == 1);
            CHECK(wk_wait_answer(&wk, got, &glen, 5000) && (got[3] & 0x0F) == 0);
            db_store_counters(&w1);
            CHECK(w1.wa_cold == w0.wa_cold + 1 && w1.wa_ok == w0.wa_ok && w1.attach_ok == w0.attach_ok + 1);

            /* W3: another worker has the zone's claim: this worker joins it and parks (it does not attach beside it) */
            CHECK(evict_zone("wq5.test.") && stored_only("wq5.test."));
            drain_wakes();
            zref_t z5;
            CHECK(zref_of("wq5.test.", &z5) && z5.zid != ZREF_NOZID);
            db_store_counters(&w0);
            CHECK(park_att_claim((uint16_t)z5.sview, z5.zid, 3) == 1);
            wk_send(&wk, "wq5.test.", 6);
            CHECK(wk.w.n_tx == 0 && wk.table.nwait == 1);
            db_store_counters(&w1);
            CHECK(w1.wa_claim == w0.wa_claim + 1);
            CHECK(wk_wait_answer(&wk, got, &glen, 5000) && (got[3] & 0x0F) == 0);     /* (the worker's own request for the zone: a store thread did it) */

            /* W4: the staging table refuses (full): the zone is not attached by the worker and the entry that was made is given back */
            CHECK(evict_zone("wq6.test."));
            drain_wakes();
            db_store_counters(&w0);
            db_store_test_stg_fail = 1;
            wk_send(&wk, "wq6.test.", 6);
            CHECK(wk.w.n_tx == 0 && wk.table.nwait == 1);
            db_store_counters(&w1);
            CHECK(w1.wa_full == w0.wa_full + 1 && w1.wa_ok == w0.wa_ok);
            CHECK(wk_wait_answer(&wk, got, &glen, 5000) && (got[3] & 0x0F) == 0);
            /* (nothing is left of the worker's entry: the store thread that was asked attached the zone meanwhile, and its version is the only one more; read before the answer the count raced with that attach) */
            db_store_counters(&w1);
            CHECK(w1.wa_ok == w0.wa_ok && w1.versions_live == w0.versions_live + 1);
            zref_t z6;
            CHECK(zref_of("wq6.test.", &z6) && z6.zid != ZREF_NOZID && park_att_claim((uint16_t)z6.sview, z6.zid, 6) == 1 && park_att_leave((uint16_t)z6.sview, z6.zid, 6));   /* (the claim was left) */

            /* W5: the worker attach as the lookup would make it (a direct call): staged, then registered or dropped by a store thread */
            CHECK(evict_zone("wq7.test."));
            drain_wakes();
            db_store_counters(&w0);
            zref_t z7;
            CHECK(zref_of("wq7.test.", &z7) && z7.zid != ZREF_NOZID);
            rcu_aux_read_lock();
            zone_db_snapshot_t *snw = acquire_zone_snapshot();
            view_snapshot_t *vsw = snapshot_find_view(snw, "default");
            CHECK(vsw != NULL);
            bool wa = vsw && ops->worker_attach(vsw, &z7, 0);
            rcu_aux_read_unlock();
            CHECK(wa);                                                                   /* (staged: answers from the worker's entry) */
            db_store_counters(&w1);
            CHECK(w1.wa_ok == w0.wa_ok + 1);
            for (int t = 0; t < 2500 && w1.wa_adopted == w0.wa_adopted; t++) {
                usleep(2000);
                db_store_counters(&w1);
            }
            CHECK(w1.wa_adopted + w1.wa_lost == w0.wa_adopted + w0.wa_lost + 1);

            /* W5b: the zone is deleted from the store between the staging and the registration (a store thread is held): the registration finds no record, the staged zone and its entry go, and
             *      nothing is left of them (a worker's answer from the staged entry was the version the record had) */
            {
                batch_begin(a[0], &e, 93, KDB_BATCH_DIFF);
                send_zone(a[0], &e, "wd.test.", 3, 0, 5100);
                batch_end(a[0], &e, &mainc, 93, 1, 0);
                warm_zone("wd.test.");
                CHECK(evict_zone("wd.test."));
                zref_t zd;
                CHECK(zref_of("wd.test.", &zd) && zd.zid != ZREF_NOZID);
                const uint64_t vl0 = settled_versions();
                db_store_counters(&w0);
                atomic_store(&g_adopt_hold, true);
                db_store_test_adopt_hook = adopt_hold_hook;
                rcu_aux_read_lock();
                snw = acquire_zone_snapshot();
                vsw = snapshot_find_view(snw, "default");
                const bool staged = vsw && ops->worker_attach(vsw, &zd, 0);
                rcu_aux_read_unlock();
                CHECK(staged);
                CHECK(in_memory("wd.test."));                                          /* (answered from the staged entry) */
                uint64_t fs0[ZCTR_N], fs1[ZCTR_N], zs0, zs1;
                uint8_t sout[1500];
                dbreg_fold_totals(fs0, &zs0);
                for (int i = 0; i < 3; i++) CHECK(ask_engine(&g_wctx, &g_cc, "wd.test.", 6, sout) > 12);
                CHECK(dbreg_delete("default", "wd.test.", 0) >= 0);                       /* (the store forgets the zone: the registry never had it) */
                atomic_store(&g_adopt_hold, false);                                      /* (the store thread goes on) */
                for (int t = 0; t < 2500; t++) {
                    db_store_counters(&w1);
                    if (w1.wa_lost > w0.wa_lost) break;
                    usleep(2000);
                }
                db_store_test_adopt_hook = NULL;
                CHECK(w1.wa_lost == w0.wa_lost + 1 && w1.wa_adopted == w0.wa_adopted);
                CHECK(!zref_of("wd.test.", &zd));                                       /* (not in the store, not staged, not in memory) */
                wait_retired();
                db_store_counters(&w1);
                CHECK(versions_at_most(vl0) <= vl0);                             /* (the entry was given back) */
                dbreg_fold_totals(fs1, &zs1);
                CHECK_MSG(fs1[ZCTR_QUERIES] == fs0[ZCTR_QUERIES] + 3 && zs1 == zs0, "the queries answered from the staged entry: folded %llu -> %llu (want +3), zones %llu -> %llu",
                          (unsigned long long)fs0[ZCTR_QUERIES], (unsigned long long)fs1[ZCTR_QUERIES], (unsigned long long)zs0, (unsigned long long)zs1);      /* (they were in no total: CI flake row 163) */
            }

            /* W5c: the registration of a staged zone finds no view for the store's id (the store is closing, or the id is not one): the staged element leaves the table all the same (it held the zone's slot and its entry for ever) */
            {
                batch_begin(a[0], &e, 94, KDB_BATCH_DIFF);
                send_zone(a[0], &e, "wn.test.", 3, 0, 5200);
                batch_end(a[0], &e, &mainc, 94, 1, 0);
                warm_zone("wn.test.");
                CHECK(evict_zone("wn.test."));
                zref_t zn;
                CHECK(zref_of("wn.test.", &zn) && zn.zid != ZREF_NOZID);
                drain_wakes();
                const uint64_t vl0 = settled_versions();
                db_store_counters(&w0);
                atomic_store(&db_store_test_adopt_noview, true);
                rcu_aux_read_lock();
                snw = acquire_zone_snapshot();
                vsw = snapshot_find_view(snw, "default");
                const bool staged = vsw && ops->worker_attach(vsw, &zn, 0);
                rcu_aux_read_unlock();
                CHECK(staged);
                for (int t = 0; t < 2500; t++) {
                    db_store_counters(&w1);
                    if (w1.wa_lost > w0.wa_lost) break;
                    usleep(2000);
                }
                atomic_store(&db_store_test_adopt_noview, false);
                CHECK(w1.wa_lost == w0.wa_lost + 1 && w1.wa_adopted == w0.wa_adopted);
                wait_retired();
                db_store_counters(&w1);
                CHECK(versions_at_most(vl0) <= vl0);                             /* (the entry was given back) */
                CHECK(stored_only("wn.test."));                                         /* (not in memory, not staged) */
                rcu_aux_read_lock();
                snw = acquire_zone_snapshot();
                vsw = snapshot_find_view(snw, "default");
                CHECK(vsw && zref_of("wn.test.", &zn) && ops->worker_attach(vsw, &zn, 0));       /* (the zone's slot of the staging table is free: it is staged again) */
                rcu_aux_read_unlock();
                for (int t = 0; t < 2500 && !(in_memory("wn.test.") && dbdir()->attach_get(zn.zid)); t++) usleep(2000);
                CHECK(in_memory("wn.test.") && dbdir()->attach_get(zn.zid) != NULL);        /* (and registered this time) */
            }

            /* W5d (0.7 M4): a write to the record that is no new version (a stamp, a flag: the store's sequence word moves) between the staging and the registration does not take the zone away: the record is compared
             *      as it always was when the word is not the same, and it is the same version */
            {
                batch_begin(a[0], &e, 95, KDB_BATCH_DIFF);
                send_zone(a[0], &e, "wf.test.", 3, 0, 5300);
                batch_end(a[0], &e, &mainc, 95, 1, 0);
                warm_zone("wf.test.");
                CHECK(evict_zone("wf.test."));
                zref_t zf;
                CHECK(zref_of("wf.test.", &zf) && zf.zid != ZREF_NOZID);
                dbdir_rec_t rf0, rf1;
                CHECK(ops->rec_get("default", "wf.test.", &rf0) && rf0.seq_set);
                db_store_counters(&w0);
                atomic_store(&g_adopt_hold, true);
                db_store_test_adopt_hook = adopt_hold_hook;
                rcu_aux_read_lock();
                snw = acquire_zone_snapshot();
                vsw = snapshot_find_view(snw, "default");
                const bool staged = vsw && ops->worker_attach(vsw, &zf, 0);
                rcu_aux_read_unlock();
                CHECK(staged);
                ops->note_flags(zf.zid, 0x0100, 0);                                    /* (a write to the record: the word moves, the version does not) */
                CHECK(ops->rec_get("default", "wf.test.", &rf1) && rf1.seq != rf0.seq && rf1.serial == rf0.serial && memcmp(rf1.digest, rf0.digest, 32) == 0);
                CHECK(!ops->rec_unchanged(&rf0));
                atomic_store(&g_adopt_hold, false);
                for (int t = 0; t < 2500; t++) {
                    db_store_counters(&w1);
                    if (w1.wa_adopted + w1.wa_lost > w0.wa_adopted + w0.wa_lost) break;
                    usleep(2000);
                }
                db_store_test_adopt_hook = NULL;
                CHECK(w1.wa_adopted == w0.wa_adopted + 1 && w1.wa_lost == w0.wa_lost);        /* (registered, not dropped) */
                CHECK(in_memory("wf.test.") && ops->attach_get(zf.zid) != NULL);
                ops->note_flags(zf.zid, 0, 0x0100);
            }

            /* W6: a zone whose record is damaged: the worker does not attach it (the checksum), says nothing, and the zone is left to the store threads that read it from the database */
            {
                const char *wz = "w1.test.";
                batch_begin(a[0], &e, 90, KDB_BATCH_DIFF);
                send_zone(a[0], &e, wz, 5, 0, 5001);
                batch_end(a[0], &e, &mainc, 90, 1, 0);
                warm_zone(wz);
                CHECK(evict_zone(wz) && damage_record(sdir, wz));
                zref_t zw;
                CHECK(zref_of(wz, &zw) && zw.zid != ZREF_NOZID);
                db_store_counters(&w0);
                rcu_aux_read_lock();
                snw = acquire_zone_snapshot();
                vsw = snapshot_find_view(snw, "default");
                const bool bad = vsw && ops->worker_attach(vsw, &zw, 0);
                rcu_aux_read_unlock();
                CHECK(!bad);
                db_store_counters(&w1);
                CHECK(w1.wa_fail == w0.wa_fail + 1 && w1.wa_ok == w0.wa_ok && w1.versions_live == w0.versions_live);
                CHECK(park_att_claim((uint16_t)zw.sview, zw.zid, 6) == 1 && park_att_leave((uint16_t)zw.sview, zw.zid, 6));                         /* (the claim was left) */
            }

            /* W7: the zone's name server is in another stored zone that is not in memory: the worker leaves it to the store threads, which attach both (the glue of the first answer) */
            {
                g_zone_ns = "ns.sib.test.";
                batch_begin(a[0], &e, 91, KDB_BATCH_DIFF);
                send_zone(a[0], &e, "w2.test.", 6, 0, 5002);
                g_zone_ns = NULL;
                send_zone(a[0], &e, "sib.test.", 7, 0, 5003);
                batch_end(a[0], &e, &mainc, 91, 2, 0);
                warm_zone("w2.test.");
                warm_zone("sib.test.");
                CHECK(evict_zone("w2.test.") && evict_zone("sib.test."));
                drain_wakes();
                db_store_counters(&w0);
                wk_send(&wk, "w2.test.", 6);
                CHECK(wk.w.n_tx == 0 && wk.table.nwait == 1);
                db_store_counters(&w1);
                CHECK(w1.wa_decline == w0.wa_decline + 1 && w1.wa_ok == w0.wa_ok);
                CHECK(wk_wait_answer(&wk, got, &glen, 5000) && (got[3] & 0x0F) == 0);
                CHECK(in_memory("w2.test.") && in_memory("sib.test."));
            }

            /* W8: above the hard line of memory-limit the store threads make room first: the worker leaves it */
            CHECK(evict_zone("wq2.test.") && stored_only("wq2.test."));
            drain_wakes();
            db_store_counters(&w0);
            dbreg_cache_set_limit(1);
            wk_send(&wk, "wq2.test.", 6);
            dbreg_cache_set_limit(0);
            CHECK(wk.w.n_tx == 0 && wk.table.nwait == 1);
            db_store_counters(&w1);
            CHECK(w1.wa_over == w0.wa_over + 1);
            CHECK(wk_wait_answer(&wk, got, &glen, 5000) && (got[3] & 0x0F) == 0);

            /* W9: the zone's name is not the record's (the zone id is another zone's now), a state that is not stored, a view that is shared by in-view: nothing is done */
            /* (W8's room making may have taken wq1 out of memory already) */
            {
                zref_t zz;
                zref_clear(&zz);
                CHECK((!in_memory("wq1.test.") || evict_zone("wq1.test.")) && zref_of("wq1.test.", &zz) && zz.zid != ZREF_NOZID);
                rcu_aux_read_lock();
                snw = acquire_zone_snapshot();
                vsw = snapshot_find_view(snw, "default");
                zref_t bad1 = zz;
                snprintf(bad1.name, sizeof(bad1.name), "a1.tesx.");                      /* (the same length, another name) */
                zref_t bad2 = zz;
                bad2.hview = "another";
                zref_t bad3 = zz;
                bad3.zstate = ZREF_ST_KNOWN;
                zref_t bad4 = zz;
                bad4.zid = ZREF_NOZID;
                CHECK(vsw && !ops->worker_attach(vsw, &bad1, 0) && !ops->worker_attach(vsw, &bad2, 0) && !ops->worker_attach(vsw, &bad3, 0) && !ops->worker_attach(vsw, &bad4, 0));
                rcu_aux_read_unlock();
                atomic_store(&g_rd_stop, false);
            }
        }

        /* W10: attaches and detaches that race (TSan, ASan): a worker attaches zones as fast as they leave, other threads answer from them; afterwards every entry that was made is accounted for */
        if (map) {
            enum { RZ = 6 };
            static char rzn[RZ][24];
            batch_begin(a[0], &e, 92, KDB_BATCH_DIFF);
            for (int i = 0; i < RZ; i++) {
                snprintf(rzn[i], sizeof(rzn[i]), "rc%d.test.", i);
                send_zone(a[0], &e, rzn[i], (uint32_t)(10 + i), 0, 6000 + i);
            }
            batch_end(a[0], &e, &mainc, 92, RZ, 0);
            for (int i = 0; i < RZ; i++) warm_zone(rzn[i]);
            for (int i = 0; i < RZ; i++) CHECK(evict_zone(rzn[i]));                                       /* (out of memory: what the race attaches is counted from nothing) */
            db_store_counters_t base;
            db_store_counters(&base);
            const int64_t vbase = (int64_t)base.versions_live - (int64_t)dbdir()->attach_count();         /* (zones that an install made have no version of the store's attach) */
            atomic_store(&g_rd_stop, false);
            atomic_store(&g_rd_pause_us, 200);
            atomic_store(&g_rd_ok, 0);
            atomic_store(&g_rd_gone, 0);
            atomic_store(&g_rd_bad, 0);
            pthread_t rt[2], at;
            CHECK(pthread_create(&rt[0], NULL, reader_thread, (void *)(uintptr_t)"www.rc1.test.") == 0);
            CHECK(pthread_create(&rt[1], NULL, reader_thread, (void *)(uintptr_t)"www.rc4.test.") == 0);
            atomic_store(&g_wa_stop, false);
            atomic_store(&g_wa_done, 0);
            struct wa_arg { const dbdir_ops_t *ops; char (*names)[24]; } wargs = { ops, rzn };
            CHECK(pthread_create(&at, NULL, wa_thread, &wargs) == 0);
            uint64_t ev = 0;
            struct timespec t0, t1;
            clock_gettime(CLOCK_MONOTONIC, &t0);
            do {
                for (int i = 0; i < RZ; i++) ev += dbreg_test_evict_default(rzn[i]) ? 1 : 0;
                usleep(400);                                                   /* (the registry's lock is not the evictor's alone: the registrations of the staged zones take it) */
                clock_gettime(CLOCK_MONOTONIC, &t1);
            } while ((t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000 < (UNDER_TSAN_TEST ? 2500 : 1200));
            atomic_store(&g_rd_stop, true);
            atomic_store(&g_rd_pause_us, 0);
            atomic_store(&g_wa_stop, true);
            pthread_join(at, NULL);
            pthread_join(rt[0], NULL);
            pthread_join(rt[1], NULL);
            printf("  attach race: %llu evictions, %llu worker attaches, reader: ok %llu not-ready %llu bad %llu\n", (unsigned long long)ev, (unsigned long long)atomic_load(&g_wa_done),
                   (unsigned long long)atomic_load(&g_rd_ok), (unsigned long long)atomic_load(&g_rd_gone), (unsigned long long)atomic_load(&g_rd_bad));
            CHECK(atomic_load(&g_rd_bad) == 0);
            CHECK(atomic_load(&g_wa_done) > 0);
            /* quiet: every staged zone was registered or dropped; no entry of a worker attach is left over */
            uint64_t last = 0;
            for (int t = 0; t < 2500; t++) {
                db_store_counters(&w1);
                if (w1.wa_adopted + w1.wa_lost == w1.wa_ok && !park_attach_pending() && w1.wa_ok == last) break;
                last = w1.wa_ok;
                usleep(4000);
            }
            db_store_counters(&w1);
            CHECK(w1.wa_adopted + w1.wa_lost == w1.wa_ok);
            wait_retired();
            db_store_counters(&w1);
            CHECK((int64_t)w1.versions_live - (int64_t)dbdir()->attach_count() == vbase + 0);               /* (one version for every zone in memory: no entry was lost to the race) */
        }
        wk_free(&wk);
        atomic_store(&db_store_test_resident, false);
    }

    free(old_copy);
    gc_snapshot_wait_idle();                                                 /* (the reclaim thread that the last delta started: joined, not left to the exit) */
    /* -- 0.7 fix 8: the zones that are in memory when the server stops are written to hot.list, the most used first: wq5 is asked for most, wq2 next */
    uint32_t hot_zid5 = STORE_NONE, hot_zid2 = STORE_NONE, hot_zid3 = STORE_NONE;
    size_t hot_attached = 0;
    {
        uint8_t out[1232];
        zref_t zq;
        /* (the W section's room making under the hard line may have taken wq5 or wq2 out of memory: the engine alone does not attach, so put them back first) */
        if (!in_memory("wq5.test.")) db_store_attach_zone("default", "wq5.test.");
        if (!in_memory("wq2.test.")) db_store_attach_zone("default", "wq2.test.");
        for (int i = 0; i < 40000; i++) (void)ask_engine(&g_wctx, &g_cc, "www.wq5.test.", 1, out);
        for (int i = 0; i < 30000; i++) (void)ask_engine(&g_wctx, &g_cc, "www.wq2.test.", 1, out);
        CHECK(zref_of("wq5.test.", &zq) && zq.entry);
        hot_zid5 = zq.zid;
        CHECK(zref_of("wq2.test.", &zq) && zq.entry);
        hot_zid2 = zq.zid;
        /* 0.7 fix D: only the zones that have answered a query since they came into memory are on the list: wq3 is made resident again by an attach that nobody asked for (a fresh entry with no query) */
        if (in_memory("wq3.test.")) CHECK(evict_zone("wq3.test."));
        db_store_attach_zone("default", "wq3.test.");
        CHECK(zref_of("wq3.test.", &zq) && zq.entry && zone_queries32(zq.entry) == 0);
        hot_zid3 = zq.zid;
        const size_t resident = dbdir()->attach_count();
        size_t pos = 0;
        for (zdir_elem_t *z; (z = dbdir()->attach_next(&pos)) != NULL;) {
            zone_db_entry_t *ze = zdir_entry(z);
            if (ze && ze->source == ZONE_SRC_DB && (z->kind & ZDIR_K_STORED) && zone_queries32(ze) > 0) hot_attached++;
        }
        CHECK(hot_attached >= 2 && hot_attached < resident);                     /* (wq5 and wq2 are asked for, wq3 is resident and is not) */
    }
    db_store_stop();
    /* -- a stop is a clean stop: the next open says so, replays nothing and (after a reboot) does not rebuild */
    {
        int dfd = open(sdir, O_RDONLY | O_DIRECTORY);
        store_opts_t so;
        store_opts_default(&so);
        so.boot_id = 4242;                                                   /* (another boot than the one the store was written in) */
        store_t *s2 = NULL;
        CHECK(dfd >= 0 && store_open(dfd, &so, &s2) == 0 && s2);
        if (s2) {
            store_stats_t ss2;
            store_stats(s2, &ss2);
            CHECK(ss2.recovery.was_clean && ss2.recovery.records_replayed == 0 && !ss2.recovery.rebuilt && !ss2.recovery.journal_torn);
            CHECK(ss2.zones_stored >= NZ - 1);
            uint32_t *hids = NULL;
            size_t hn = 0;
            CHECK(store_hot_read(s2, &hids, &hn) == 0 && hn == hot_attached && hids);        /* (every zone that was asked for, once) */
            bool has3 = false;
            for (size_t i = 0; hids && i < hn; i++) has3 = has3 || hids[i] == hot_zid3;
            CHECK(!has3);                                                                    /* (and not the one that only an attach made resident) */
            CHECK(hids && hn >= 2 && hids[0] == hot_zid5 && hids[1] == hot_zid2);              /* (the most asked for first) */
            bool dup = false;
            for (size_t i = 0; hids && i < hn; i++)
                for (size_t j = i + 1; j < hn; j++) dup = dup || hids[i] == hids[j];
            CHECK(!dup);
            free(hids);
            db_store_counters_t hc;
            db_store_counters(&hc);
            CHECK(hc.hot_written == hot_attached && hc.hot_state == 0);
            (void)store_close(s2);
        }
        if (dfd >= 0) close(dfd);
    }
    db_store_frontend_close();                                                  /* (the directory and its lock are the next process's) */
    char cmd[700];
    if (strcmp(mode, "map") == 0 && g_self[0]) {                             /* the next start (a process of its own): hot.list is read and attached in the background */
        for (int ph = 0; ph < 5; ph++) {
            snprintf(cmd, sizeof(cmd), "%s hot %s %d", g_self, dir, ph);
            CHECK(run_part(cmd) == 0);
        }
        snprintf(cmd, sizeof(cmd), "%s attab %s", g_self, dir);                 /* 0.7 M4: the attach table grows outside the registry's lock */
        CHECK(run_part(cmd) == 0);
    }
    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    (void)!system(cmd);
    printf("%d checks, %d failed\n", g_checks, g_failed);
    return g_failed ? 1 : 0;
}

/* ---------------------------------------------------------------- 0.7 M4: the table of the attached zones grows outside the registry's lock */
/* The table (dns_db_store.c, AT) was made again inside the registry's lock at every doubling: 500,000 zones took 50 to 100 ms in which every attach waited.  A thread now makes the next table when the
 * table is three eighths full, the writers go on, and what they did meanwhile is done again on the new table inside the lock before it is put in.  Here a writer puts 400,000 elements (and takes a part of them
 * out again, so that the log has removals) while readers look every id up in a read section: an element that was put and not taken out is always found, whatever table the reader has; one that is found is
 * the right one.  The longest put (the room and the put of one element) is measured, and the growths that were made inside the lock are counted (the first table, and a table that filled up before the next
 * one was ready: at most a few; before this every doubling). */
#define AT_N (UNDER_TSAN_TEST ? 60000 : 400000)
static _Atomic uint32_t g_at_hi;                 /* the ids up to this one are put */
static _Atomic bool g_at_stop;
static _Atomic uint64_t g_at_bad, g_at_looks;
static zdir_elem_t **g_at_el;
static void *at_reader(void *arg) {
    uint64_t x = (uint64_t)(uintptr_t)arg * 0x9E3779B97F4A7C15ull + 1;
    while (!atomic_load(&g_at_stop)) {
        const uint32_t hi = atomic_load_explicit(&g_at_hi, memory_order_acquire);
        if (hi == 0) continue;
        for (int k = 0; k < 64; k++) {
            x ^= x << 13; x ^= x >> 7; x ^= x << 17;
            const uint32_t z = 1 + (uint32_t)(x % hi);
            rcu_aux_read_lock();
            const zdir_elem_t *e = dbdir()->attach_get(1000000 + z);
            rcu_aux_read_unlock();
            atomic_fetch_add(&g_at_looks, 1);
            if (e && e->zid != 1000000 + z) atomic_fetch_add(&g_at_bad, 1);               /* (the wrong element) */
            if (!e && z % 7 != 0) atomic_fetch_add(&g_at_bad, 1);               /* (an element that is in the table, and was never taken out, is missing) */
        }
    }
    return NULL;
}
/* The prepared growth in the cases that a writer that goes on makes hard.  The thread that prepares the table is held (db_store_test_prep_hook) after it has copied the table and before it takes the lock, and the
 * test does what the registry does meanwhile; then it is let go and the table is looked at: an element that was re-keyed and hidden is nowhere (it was put under the old id in the new table by the log, with
 * the id it has now: a stale element that a lock-free reader would find, and use after it was freed), an element that was taken out is not there, the one that was re-keyed and put back is there under its new id. */
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define AT_SLOW 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
#define AT_SLOW 1
#endif
#endif
#ifndef AT_SLOW
#define AT_SLOW 0
#endif
static _Atomic bool g_pp_hold;
static _Atomic int g_pp_calls;
static _Atomic int g_pp_where;                           /* where the thread is held: 0 after it has copied the table, 1 when it starts (before its read section) */
static void prep_hold_hook(int where) {
    if (where != atomic_load(&g_pp_where)) return;
    atomic_fetch_add(&g_pp_calls, 1);
    for (int t = 0; t < 20000 && atomic_load(&g_pp_hold); t++) usleep(1000);
}
static zdir_elem_t *at_new(uint32_t zid) {
    zdir_elem_t *el = calloc(1, sizeof(*el));
    el->zid = zid;
    return el;
}
static bool at_put(const dbdir_ops_t *ops, zdir_elem_t *el) { return ops->attach_reserve(1) && ops->attach_put(el); }
static void at_rekey(zdir_elem_t *el, uint32_t zid) { __atomic_store_n(&el->zid, zid, __ATOMIC_RELAXED); }
static bool at_wait_prep(const dbdir_ops_t *ops, bool on, int ms) {
    for (int t = 0; t < ms; t++) {
        if ((ops->counters(9) != 0) == on) return true;
        usleep(1000);
    }
    return false;
}
/* the number of elements of the table that are the pointer `p` */
static int at_count_ptr(const dbdir_ops_t *ops, const zdir_elem_t *p) {
    int n = 0;
    size_t pos = 0;
    rcu_aux_read_lock();
    for (zdir_elem_t *e; (e = ops->attach_next(&pos)) != NULL;) n += e == p;
    rcu_aux_read_unlock();
    return n;
}
/* every element of the table has the id that it is put under (a stale element has another) */
static size_t at_scan_ok(const dbdir_ops_t *ops) {
    size_t n = 0, pos = 0;
    rcu_aux_read_lock();
    for (zdir_elem_t *e; (e = ops->attach_next(&pos)) != NULL;) {
        if (ops->attach_get(e->zid) == e) n++;
        else n += 1000000000ull;                                                /* (a stale one: the sum is then far off) */
    }
    rcu_aux_read_unlock();
    return n;
}
/* fills the table with elements of ids base.. until a growth is being prepared (the hook holds the thread when it has copied the table); false: it did not start */
static bool at_fill_to_prep(const dbdir_ops_t *ops, uint32_t base, zdir_elem_t ***arr, uint32_t *n) {
    const uint32_t max = 200000;
    *arr = calloc(max, sizeof(**arr));
    *n = 0;
    while (*n < max && ops->counters(9) == 0) {
        zdir_elem_t *el = at_new(base + *n);
        (*arr)[(*n)++] = el;
        if (!at_put(ops, el)) return false;
    }
    return ops->counters(9) != 0;
}
/* the grace period after elements were taken out of the table: true when every reader that may have found them has left, and only then may they be freed.  The thread that makes a bigger table
 * (att_prep_thread()) reads the elements in its read section, and on a loaded host (ASan, the suite in parallel) that section can outlast a short wait: an element freed after a wait that ran out
 * was read after its free (heap-use-after-free in att_zid() under ASan).  A wait that runs out is a failure, and the elements are then left unfreed (a leak in a test, not a use after free) */
static bool at_grace(void) {
    const bool ok = rcu_writer_wait_until_safe(rcu_writer_advance_epoch(), 60000);
    CHECK_MSG(ok, "a reader stayed in its read section for 60 s: the elements taken out are not freed");
    return ok;
}
static void at_drop_all(const dbdir_ops_t *ops, zdir_elem_t **arr, uint32_t n) {
    CHECK(at_wait_prep(ops, false, 20000));                                       /* (a thread that makes a table reads the elements: they are not freed meanwhile) */
    for (uint32_t i = 0; i < n; i++) ops->attach_remove(arr[i]);
    if (at_grace())
        for (uint32_t i = 0; i < n; i++) free(arr[i]);
    free(arr);
}

static void at_scenarios(const dbdir_ops_t *ops) {
    zdir_elem_t **a;
    uint32_t n;
    /* A: re-keyed and hidden, re-keyed and put back, put and hidden, taken out, all while the table is made */
    atomic_store(&g_pp_hold, true);
    atomic_store(&g_pp_calls, 0);
    db_store_test_prep_hook = prep_hold_hook;
    CHECK(at_fill_to_prep(ops, 3000000, &a, &n));
    for (int t = 0; t < 20000 && atomic_load(&g_pp_calls) == 0; t++) usleep(1000);
    CHECK(atomic_load(&g_pp_calls) == 1 && ops->counters(9) == 1);               /* (the table is copied; the thread waits) */
    const uint64_t bg0 = ops->counters(8);
    zdir_elem_t *x = a[100], *r = a[200], *w = a[300];
    ops->attach_remove(x);                                                       /* x: the zone is re-keyed and then hidden (shadowed): taken out, given the id of its new record, never put back */
    at_rekey(x, 7000000);
    ops->attach_remove(r);                                                       /* r: taken out (evicted), and freed later */
    ops->attach_remove(w);                                                       /* w: re-keyed and put back */
    at_rekey(w, 7000300);
    CHECK(at_put(ops, w));
    zdir_elem_t *y = at_new(5000001), *z = at_new(5000011);
    CHECK(at_put(ops, y) && at_put(ops, z));                                     /* put while the table is made, with the id they had then ... */
    ops->attach_remove(y);                                                       /* y: re-keyed and put back under another id */
    at_rekey(y, 5000002);
    CHECK(at_put(ops, y));
    ops->attach_remove(z);                                                       /* z: re-keyed and hidden: the logged put has the id it had then, not the one it has now */
    at_rekey(z, 5000012);
    /* (Gemini audit F-05) the count of the table is read with no lock (the cache manager's sample, dir_counters(4)) while the thread puts its table in (att_install_locked(), AT.lock only): an atomic,
     * else a data race that ThreadSanitizer reports here.  The reads take no lock in between (at_wait_prep() would order them after the write) */
    atomic_store(&g_pp_hold, false);
    {
        uint64_t reads = 0;
        for (int t = 0; t < 2000000 && (ops->counters(8) == bg0 || t < 1000); t++) {      /* (at least 1000 reads: none of them waits for the thread, whose put may come first) */
            CHECK(ops->counters(4) > 0);
            CHECK(ops->attach_sample((uint64_t)t * 0x9E3779B97F4A7C15ull) != NULL);
            reads++;
        }
        CHECK(ops->counters(4) > 0 && reads >= 1000);
    }
    CHECK(at_wait_prep(ops, false, 20000));
    CHECK(ops->counters(8) == bg0 + 1);                                          /* (the prepared table was put in) */
    rcu_aux_read_lock();
    CHECK(ops->attach_get(3000100) == NULL && ops->attach_get(7000000) == NULL);   /* x: nowhere */
    CHECK(ops->attach_get(3000200) == NULL);                                       /* r: out */
    CHECK(ops->attach_get(3000300) == NULL && ops->attach_get(7000300) == w);      /* w: under the new id only */
    CHECK(ops->attach_get(5000001) == NULL && ops->attach_get(5000002) == y);      /* y: under the new id only */
    CHECK(ops->attach_get(5000011) == NULL && ops->attach_get(5000012) == NULL);   /* z: nowhere */
    rcu_aux_read_unlock();
    CHECK(at_count_ptr(ops, x) == 0 && at_count_ptr(ops, r) == 0 && at_count_ptr(ops, z) == 0 && at_count_ptr(ops, y) == 1 && at_count_ptr(ops, w) == 1);
    CHECK(at_scan_ok(ops) == (size_t)n - 1);                                           /* (n put; x and r are out, z is nowhere, y is new: n - 2 + 1) */
    free(x);                                                                     /* (freed after the table was put in, as the registry does after the grace period: nothing of the table has them) */
    free(r);
    free(z);
    CHECK(at_scan_ok(ops) == (size_t)n - 1);                                           /* (a stale pointer to a freed element would be read here) */
    a[100] = a[200] = a[300] = NULL;
    ops->attach_remove(y);
    free(y);
    for (uint32_t i = 0; i < n; i++)
        if (a[i]) {
            ops->attach_remove(a[i]);
            free(a[i]);
        }
    ops->attach_remove(w);
    free(w);
    free(a);
    db_store_test_prep_hook = NULL;
    CHECK(at_wait_prep(ops, false, 2000));

    /* B: the log of the writers cannot grow: the prepared table is dropped and the growth is made inside the lock, as it was */
    atomic_store(&g_pp_hold, true);
    atomic_store(&g_pp_calls, 0);
    db_store_test_prep_hook = prep_hold_hook;
    CHECK(at_fill_to_prep(ops, 4000000, &a, &n));
    for (int t = 0; t < 20000 && atomic_load(&g_pp_calls) == 0; t++) usleep(1000);
    const uint64_t bg1 = ops->counters(8), gr1 = ops->counters(6);
    atomic_store(&db_store_test_plog_fail, 1);                                    /* (from here: the table is copied, the thread waits; the next put cannot be logged) */
    zdir_elem_t *e1 = at_new(4900001), *e2 = at_new(4900002);
    CHECK(at_put(ops, e1) && at_put(ops, e2));                                   /* (the first of them cannot be logged) */
    atomic_store(&g_pp_hold, false);
    CHECK(at_wait_prep(ops, false, 20000));
    CHECK(ops->counters(8) == bg1 && ops->counters(6) == gr1);                    /* (nothing was put in) */
    CHECK(atomic_load(&db_store_test_plog_fail) == 0);
    db_store_test_prep_hook = NULL;
    zdir_elem_t **more = calloc(40000, sizeof(*more));
    for (int i = 0; i < 40000; i++) {                                            /* (the table goes on to fill and grows inside the lock when it is half full, or by a new preparation) */
        more[i] = at_new(4950000 + (uint32_t)i);
        CHECK(at_put(ops, more[i]));
        if (i == 0) CHECK(at_wait_prep(ops, false, 20000));
    }
    CHECK(at_wait_prep(ops, false, 20000));
    CHECK(ops->attach_get(4900001) == e1 && ops->attach_get(4900002) == e2 && ops->attach_get(4000500) == a[500] && ops->attach_get(4950000 + 39999) == more[39999]);
    CHECK(at_scan_ok(ops) == (size_t)n + 2 + 40000);
    ops->attach_remove(e1);
    ops->attach_remove(e2);
    free(e1);
    free(e2);
    at_drop_all(ops, more, 40000);
    at_drop_all(ops, a, n);

    /* C: the table that is full of tombstones (a steady attach and eviction of the same number of zones) is made again outside the lock, at the same size */
    atomic_store(&g_pp_calls, 0);
    atomic_store(&g_pp_hold, false);
    db_store_test_prep_hook = prep_hold_hook;
    const uint32_t live = 40000;
    zdir_elem_t **ring = calloc(live, sizeof(*ring));
    for (uint32_t i = 0; i < live; i++) {
        ring[i] = at_new(6000000 + i);
        CHECK(at_put(ops, ring[i]));
    }
    CHECK(at_wait_prep(ops, false, 20000));
    const uint64_t slots2 = ops->counters(5), gr2 = ops->counters(6), bg2 = ops->counters(8);
    uint32_t next = 6000000 + live;
    zdir_elem_t *gone[4096];
    int ngone = 0;
    for (uint32_t k = 0; k < 600000; k++) {                                      /* (one out, one in: the live ones stay 40,000, the used slots grow with the tombstones) */
        const uint32_t slot = k % live;
        ops->attach_remove(ring[slot]);
        gone[ngone++] = ring[slot];                                              /* (freed after a grace period, as the registry frees an element: the thread that makes a table may be reading it) */
        ring[slot] = at_new(next++);
        CHECK(at_put(ops, ring[slot]));
        if (ngone == 4096) {
            if (at_grace())
                for (int g = 0; g < ngone; g++) free(gone[g]);
            ngone = 0;
        }
        if ((k & 1023) == 0) usleep(100);
    }
    if (at_grace())
        for (int g = 0; g < ngone; g++) free(gone[g]);
    CHECK(at_wait_prep(ops, false, 20000));
    const uint64_t gr3 = ops->counters(6) - gr2, bg3 = ops->counters(8) - bg2;
    printf("  tombstones: %llu table(s) made at %llu slots, %llu of them outside the lock; prepared growths started: %d\n", (unsigned long long)gr3, (unsigned long long)slots2, (unsigned long long)bg3, atomic_load(&g_pp_calls));
    CHECK(ops->counters(5) >= slots2);                                           /* (the size that 40,000 live elements get: four slots each; compaction itself keeps it) */
    CHECK(gr3 >= 1 && atomic_load(&g_pp_calls) >= 1 && bg3 >= (AT_SLOW ? 0 : 1));
    CHECK(at_scan_ok(ops) == live);
    at_drop_all(ops, ring, live);
    db_store_test_prep_hook = NULL;

    /* E (flake 113): elements put and taken out after the thread was started but before it was in its read section, and freed after a grace period: that grace period does not wait for the thread (it
     * has no section yet), so the log of the writers must not have them.  It had them: the log put g1 into the new table and the put of g2, whose slot is g1's (the same home slot in any table of up to
     * 2^24 slots), read g1's id after its free (heap-use-after-free in att_zid() under ASan, as in the CI run of the churn of C above). */
    atomic_store(&g_pp_where, 1);
    atomic_store(&g_pp_hold, true);
    atomic_store(&g_pp_calls, 0);
    db_store_test_prep_hook = prep_hold_hook;
    CHECK(at_fill_to_prep(ops, 9000000, &a, &n));
    for (int t = 0; t < 20000 && atomic_load(&g_pp_calls) == 0; t++) usleep(1000);
    CHECK(atomic_load(&g_pp_calls) == 1 && ops->counters(9) == 1);               /* (the thread is started and waits before its read section) */
    const uint64_t bg4 = ops->counters(8);
    const uint32_t id1 = 9900000;
    const uint64_t h1 = (((uint64_t)id1 * 0x9E3779B97F4A7C15ull) >> 32) & 0xffffff;   /* (att_hash(): the home slot in a table of up to 2^24 slots) */
    uint32_t id2 = id1 + 1;
    while ((((uint64_t)id2 * 0x9E3779B97F4A7C15ull) >> 32 & 0xffffff) != h1) id2++;
    zdir_elem_t *g1 = at_new(id1), *g2 = at_new(id2);
    CHECK(at_put(ops, g1) && at_put(ops, g2));
    ops->attach_remove(g2);
    ops->attach_remove(g1);
    CHECK(at_grace());                                                           /* (over at once: the thread holds no read section) */
    free(g1);
    free(g2);
    atomic_store(&g_pp_hold, false);
    CHECK(at_wait_prep(ops, false, 20000));
    CHECK(ops->counters(8) == bg4 + 1);                                          /* (the prepared table was put in) */
    CHECK(ops->attach_get(id1) == NULL && ops->attach_get(id2) == NULL);
    CHECK(at_scan_ok(ops) == (size_t)n);
    at_drop_all(ops, a, n);
    db_store_test_prep_hook = NULL;
    atomic_store(&g_pp_where, 0);
}

static _Atomic bool g_at_stopped;
static void *at_stop_thread(void *arg) {
    (void)arg;
    db_store_stop();
    atomic_store(&g_at_stopped, true);
    return NULL;
}
/* D: the store stops while a table is being made: the stop waits for the thread, the table is not put in, and no growth is started after it */
static void at_stop_scenario(const dbdir_ops_t *ops) {
    zdir_elem_t **a;
    uint32_t n;
    atomic_store(&g_pp_hold, true);
    atomic_store(&g_pp_calls, 0);
    atomic_store(&g_at_stopped, false);
    db_store_test_prep_hook = prep_hold_hook;
    CHECK(at_fill_to_prep(ops, 8000000, &a, &n));
    for (int t = 0; t < 20000 && atomic_load(&g_pp_calls) == 0; t++) usleep(1000);
    CHECK(atomic_load(&g_pp_calls) == 1);
    const uint64_t bg = ops->counters(8);
    pthread_t th;
    CHECK(pthread_create(&th, NULL, at_stop_thread, NULL) == 0);
    usleep(300000);
    CHECK(!atomic_load(&g_at_stopped) && ops->counters(9) == 1);                 /* (the stop is waiting for the thread that makes the table) */
    atomic_store(&g_pp_hold, false);
    pthread_join(th, NULL);
    CHECK(atomic_load(&g_at_stopped) && ops->counters(9) == 0);
    CHECK(ops->counters(8) == bg);                                               /* (the table was dropped: the store is stopping) */
    db_store_test_prep_hook = NULL;
    for (uint32_t i = 0; i < 60000; i++) {                                       /* (more elements than a growth is started for: none is) */
        zdir_elem_t *el = at_new(8500000 + i);
        CHECK(at_put(ops, el));
        ops->attach_remove(el);
        free(el);
    }
    CHECK(ops->counters(9) == 0 && ops->counters(8) == bg);
    at_drop_all(ops, a, n);
}

static int run_attab(const char *dir) {
    printf("[the attach table grows outside the registry's lock]\n");
    char sdir[600];
    snprintf(sdir, sizeof(sdir), "%s/s", dir);
    static server_config_t cfg;
    char conf[2048];
    snprintf(conf, sizeof(conf),
             "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; store \"%s\"; store-mode map; store-threads 2; store-hot-list no; }; };\n"
             "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n", sdir);
    CHECK(parse_named_conf(conf, &cfg) == 0);
    atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
    rebuild_zone_db_from_config(&cfg, false);
    char msg[400];
    CHECK(db_store_frontend_open(&cfg.database, false, (uid_t)-1, (gid_t)-1, msg, sizeof(msg)) && db_store_dir_fd() >= 0);
    CHECK(db_store_start(&cfg) && db_store_enabled());
    const dbdir_ops_t *ops = dbdir();
    CHECK(ops != NULL);
    const uint64_t g0 = ops->counters(6), b0 = ops->counters(8), slots0 = ops->counters(5);
    g_at_el = calloc((size_t)AT_N + 1, sizeof(*g_at_el));
    pthread_t rt[3];
    atomic_store(&g_at_stop, false);
    for (int i = 0; i < 3; i++) CHECK(pthread_create(&rt[i], NULL, at_reader, (void *)(uintptr_t)(i + 1)) == 0);
    int64_t worst = 0;
    for (uint32_t i = 1; i <= AT_N && g_at_el; i++) {
        zdir_elem_t *el = calloc(1, sizeof(*el));
        el->zid = 1000000 + i;                                                  /* (a range that no store zone has: only the table is looked at) */
        g_at_el[i] = el;
        struct timespec a, b;
        clock_gettime(CLOCK_MONOTONIC, &a);
        const bool ok = ops->attach_reserve(1) && ops->attach_put(el);
        clock_gettime(CLOCK_MONOTONIC, &b);
        if (!ok) CHECK(false);
        const int64_t d = (int64_t)(b.tv_sec - a.tv_sec) * 1000000000ll + (b.tv_nsec - a.tv_nsec);
        if (d > worst) worst = d;
        if (i > 50 && (i - 50) % 7 == 0) ops->attach_remove(g_at_el[i - 50]);   /* (the ids that are multiples of 7 are put and taken out 50 puts later) */
        atomic_store_explicit(&g_at_hi, i, memory_order_release);
    }
    atomic_store(&g_at_stop, true);
    for (int i = 0; i < 3; i++) pthread_join(rt[i], NULL);
    /* the table: every element that was not taken out is there, and the others are not */
    uint32_t wrong = 0;
    rcu_aux_read_lock();
    for (uint32_t i = 1; i <= AT_N && g_at_el; i++) {
        const zdir_elem_t *e = ops->attach_get(1000000 + i);
        const bool want = !(i % 7 == 0 && i + 50 <= AT_N);
        if (want ? e != g_at_el[i] : e != NULL) wrong++;
    }
    rcu_aux_read_unlock();
    const uint64_t grows = ops->counters(6) - g0, prepared = ops->counters(8) - b0;
    printf("  %d elements, %llu table(s) made (%llu of them outside the lock), slots %llu -> %llu, longest put %.2f ms, %llu lookups\n", AT_N, (unsigned long long)grows, (unsigned long long)prepared,
           (unsigned long long)slots0, (unsigned long long)ops->counters(5), (double)worst / 1e6, (unsigned long long)atomic_load(&g_at_looks));
    /* (what a descheduled thread can change is the time, and how many of the growths were ready in time: neither is asserted here; the cases that matter are held by the hook below) */
    CHECK(at_wait_prep(ops, false, 20000));
    CHECK(wrong == 0);
    CHECK(atomic_load(&g_at_bad) == 0 && atomic_load(&g_at_looks) > 1000);
    CHECK(grows >= 5);
    for (uint32_t i = 1; i <= AT_N && g_at_el; i++) {                            /* (the table is emptied: nothing is freed that a reader could have) */
        if (!(i % 7 == 0 && i + 50 <= AT_N)) ops->attach_remove(g_at_el[i]);
    }
    if (at_grace())
        for (uint32_t i = 1; i <= AT_N && g_at_el; i++) free(g_at_el[i]);
    free(g_at_el);
    at_scenarios(ops);
    at_stop_scenario(ops);                                                       /* (this stops the store) */
    printf("%d checks, %d failed\n", g_checks, g_failed);
    return g_failed ? 1 : 0;
}

/* ---------------------------------------------------------------- 0.7 fix 8: hot.list at the next start */
/* A process on the store that run_mode() left after its clean stop.  Phase 0 (store-hot-list yes, the default): the list is read, the zones are attached in its order in the background, a query for a
 * zone at the end of the list is attached at once (the queries come first), and a clean stop writes the list again.  Phase 1 (store-hot-list no): the list is not read, nothing is attached, and a
 * stop writes no list. */
static uint32_t g_hot_seen[8192];
static char g_hot_xkey[XFR_KEY_MAX + 1];                 /* the key of the copy that the list names (phases 0, 2, 4, 3) */
static int g_hot_xklen;
static uint32_t g_hot_xzid;
static _Atomic int g_hot_nseen;
static int g_hot_delay_us;
static _Atomic int g_hot_limit_at;                       /* the number of zones after which the hook puts the memory-limit on (0: never) */
static void hot_order_hook(uint32_t zid) {
    int i = atomic_fetch_add(&g_hot_nseen, 1);
    if (i < 8192) g_hot_seen[i] = zid;
    if (atomic_load(&g_hot_limit_at) && i + 1 == atomic_load(&g_hot_limit_at)) dbreg_cache_set_limit(1);      /* (every zone is above the high mark of a limit of one byte) */
    if (g_hot_delay_us) usleep((useconds_t)g_hot_delay_us);
}

extern void (*db_ingest_test_fetch_req_hook)(const char *zone);
/* the list ends: it is waited for as long as it goes on (a loaded machine takes its time for 1500 zones) */
static void hot_wait_end(void) {
    db_store_counters_t c;
    uint64_t last = 0;
    for (int t = 0; t < 7500; t++) {                                     /* (30 s in which it did not) */
        db_store_counters(&c);
        if (c.hot_state != 1) return;
        const uint64_t n = (uint64_t)atomic_load(&g_hot_nseen) + c.hot_attached + c.hot_skipped;
        if (n != last) t = 0;
        last = n;
        usleep(4000);
    }
}
static int run_hot(const char *dir, int phase) {
    printf("[hot.list: the next start, store-hot-list %s%s]\n", phase != 1 ? "yes" : "no", phase == 2 ? ", six threads of the list, and attach requests that always wait" : phase == 3 ? ", the high mark of memory-limit" : phase == 4 ? ", six threads of the list, and attach requests that wait and are not served" : "");
    char sdir[600];
    snprintf(sdir, sizeof(sdir), "%s/s", dir);
    static server_config_t cfg;
    char conf[2048];
    snprintf(conf, sizeof(conf),
             "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; store \"%s\"; store-mode map; "
             "store-threads %d; %s }; };\n"
             "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n", sdir, phase >= 2 ? 8 : 2, phase == 1 ? "store-hot-list no;" : "");
    CHECK(parse_named_conf(conf, &cfg) == 0);
    CHECK(cfg.database.store_hot_list == (phase != 1));
    atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
    rebuild_zone_db_from_config(&cfg, false);
    char msg[400];
    CHECK(db_store_frontend_open(&cfg.database, false, (uid_t)-1, (gid_t)-1, msg, sizeof(msg)) && db_store_dir_fd() >= 0);
    park_register_worker(0, -1);
    memset(&g_wctx, 0, sizeof(g_wctx));
    g_query_bg_fetch = no_bg_fetch;
    g_query_bg_attach = no_bg_fetch;
    /* the list as the last stop wrote it, read from the file before the server starts */
    uint32_t *want = NULL;
    size_t nwant = 0;
    {
        int dfd = open(sdir, O_RDONLY | O_DIRECTORY);
        store_opts_t so;
        store_opts_default(&so);
        so.boot_id = 4242;
        store_t *s0 = NULL;
        CHECK(dfd >= 0 && store_open(dfd, &so, &s0) == 0 && s0);
        /* The list is made here, from the zones that the store holds (every stored zone, by id), and not left to what the stop of the earlier process wrote: that is the zones that happened to be in
         * memory then, and the cache manager's tests before it take a part of them out (a CI machine had fewer than 256).  Every phase starts from this list; a phase's own stop rewrites it. */
        /* 0.7 (secondary store 2.2, 13): a secondary's copy (the reserved view) is on the list too, as a zone id that the database used and the store gave to a copy later may be: the list never attaches it
         * as a zone of a database view (it is looked at and skipped) */
        {
            int xv = store_view_id(s0, KARIDNS_XFR_STORE_VIEW);
            if (xv < 0) xv = store_view_add(s0, KARIDNS_XFR_STORE_VIEW);
            g_hot_xklen = xfr_key_make("default", XFR_K_CONFIG, "xfr.test.", g_hot_xkey, sizeof(g_hot_xkey));
            zone_image_t *ximg = zone_img("xfr.test.", 1);
            xfr_state_t xs = { .kind = XFR_K_CONFIG, .identity = 1, .last_ok = 1 };
            store_meta_t xm;
            memset(&xm, 0, sizeof(xm));
            xm.flags = STORE_F_XFR;
            xm.serial = 1;
            xm.stamp_time = 1;
            xfr_state_encode(&xs, xm.digest);
            CHECK(s0 && xv >= 0 && ximg && g_hot_xklen > 0 && store_put(s0, (uint16_t)xv, g_hot_xkey, (size_t)g_hot_xklen, &xm, ximg, ximg->total_size, &g_hot_xzid) == 0);
            zone_image_free(ximg);
        }
        {
            uint32_t *ids = malloc((size_t)4096 * sizeof(*ids));
            size_t nid = 0;
            uint32_t cursor = 0;
            store_zone_t sz0;
            int ir;
            while (s0 && ids && nid < 4096 && (ir = store_iter(s0, &cursor, &sz0)) != 0) {
                if (ir > 0 && sz0.state == STORE_STATE_STORED && !(sz0.flags & (STORE_F_NONSTORE | STORE_F_XFR))) ids[nid++] = sz0.zid;
            }
            CHECK(nid >= 512);                                                    /* (the store holds about a thousand zones by now) */
            if (ids && nid < 4096) {                                              /* the copy is the first of the list (the last one is a zone of the database: the query test asks for it) */
                memmove(ids + 1, ids, nid * sizeof(*ids));
                ids[0] = g_hot_xzid;
                nid++;
            }
            CHECK(s0 && ids && store_hot_write(s0, ids, nid) == 0);
            free(ids);
        }
        CHECK(s0 && store_hot_read(s0, &want, &nwant) == 0 && nwant >= 512);
        if (s0) (void)store_close(s0);
        if (dfd >= 0) close(dfd);
    }
    CHECK(db_store_start(&cfg) && db_store_enabled());
    store_t *st = db_store_handle();
    db_store_counters_t c;
    db_store_counters(&c);
    if (phase == 1) {
        CHECK(c.hot_state == 4 && c.hot_listed == 0);                              /* (4: off) */
        db_store_hot_start();                                                   /* (nothing to start) */
        usleep(200000);
        db_store_counters(&c);
        CHECK(c.hot_attached == 0 && c.hot_skipped == 0 && dbdir()->attach_count() == 0);
        uint8_t before[64], after[64];
        char hp[700];
        snprintf(hp, sizeof(hp), "%s/hot.list", sdir);
        int fd = open(hp, O_RDONLY);
        CHECK(fd >= 0 && pread(fd, before, sizeof(before), 0) == (ssize_t)sizeof(before));
        if (fd >= 0) close(fd);
        db_store_stop();
        db_store_counters(&c);
        fd = open(hp, O_RDONLY);
        CHECK(fd >= 0 && pread(fd, after, sizeof(after), 0) == (ssize_t)sizeof(after) && memcmp(before, after, sizeof(after)) == 0 && c.hot_written == 0);      /* (no list was written) */
        if (fd >= 0) close(fd);
        free(want);
        printf("%d checks, %d failed\n", g_checks, g_failed);
        return g_failed ? 1 : 0;
    }
    CHECK(c.hot_listed == nwant && c.hot_state == 0 && dbdir()->attach_count() == 0);                   /* (read, not started: no zone is in memory) */
    if (phase >= 2) {
        /* 0.7 M4: the list has three quarters of the store threads, at most six (8 store threads here: 6), takes the zones in batches in the order of the list, registers a batch in one section of the registry's lock, never
         * waits for the queries, and stops at the high mark of memory-limit (phase 3: the limit comes while the list is being worked through) */
        CHECK(nwant >= 256);
        g_hot_delay_us = 150;                                                   /* (a zone takes 150 us to come: the batches of the threads overlap) */
        atomic_store(&g_hot_nseen, 0);
        atomic_store(&g_hot_limit_at, phase == 3 ? (int)(nwant / 4) : 0);
        atomic_store(&db_store_test_hot_pending, phase == 2);                          /* (phase 2: a query always waits for a store thread: the list gives it a moment before each batch and is not starved) */
        atomic_store(&db_store_test_hot_stuck, phase == 4);                            /* (phase 4: it waits and nothing is served: the list gives way once, then goes on) */
        atomic_store(&db_store_test_hot_naps, 0);
        const uint64_t grows0 = dbdir()->counters(6);
        db_store_test_hot_hook = hot_order_hook;
        db_store_hot_start();
        db_store_counters(&c);
        const uint64_t slots1 = dbdir()->counters(5), grows1 = dbdir()->counters(6);
        CHECK(slots1 >= 4 * nwant && grows1 == grows0 + 1);                          /* (the attach table is made for the zones of the list at the start: no doubling inside the registry's lock while they come) */
        CHECK(c.hot_threads == 6 && (c.hot_state == 1 || c.hot_state == 2 || c.hot_state == 3));
        hot_wait_end();
        db_store_counters(&c);
        printf("  hot: state %llu, attached %llu, skipped %llu of %zu zones by %llu thread(s), %llu zones a second, in memory %zu\n", (unsigned long long)c.hot_state, (unsigned long long)c.hot_attached,
               (unsigned long long)c.hot_skipped, nwant, (unsigned long long)c.hot_threads, (unsigned long long)c.hot_per_s, dbdir()->attach_count());
        const int nseen = atomic_load(&g_hot_nseen);
        /* the batches were taken in the order of the list: the j-th batch that was seen first is the j-th, give or take the threads that took one and were not scheduled yet */
        {
            bool first_ok = true;
            int distinct = 0;
            const size_t nb = (nwant + 31) / 32;
            bool *seen_b = calloc(nb, 1);
            for (int i = 0; i < nseen && i < 8192 && seen_b; i++) {
                size_t pos = 0;
                while (pos < nwant && want[pos] != g_hot_seen[i]) pos++;
                if (pos == nwant) {
                    first_ok = false;
                    break;
                }
                if (!seen_b[pos / 32]) {
                    seen_b[pos / 32] = true;
                    first_ok = first_ok && pos / 32 < (size_t)distinct + 6;
                    distinct++;
                }
            }
            free(seen_b);
            CHECK(first_ok);
        }
        const uint64_t naps = atomic_load(&db_store_test_hot_naps);
        const uint64_t nbatches = (nwant + 31) / 32;
        if (phase == 2) CHECK(naps >= (HOT_YIELD_US / HOT_NAP_US) * nbatches);                                            /* (the whole moment, HOT_YIELD_US in naps of HOT_NAP_US, before every batch) */
        if (phase == 4) CHECK(naps >= nbatches && naps <= nbatches + 6);                        /* (one nap before every batch, and one for the thread that finds the end: nothing was served) */
        if (phase == 2 || phase == 4) {
            CHECK(c.hot_state == 2 && nseen == (int)nwant);                                      /* (2: done; every zone of the list was looked at once) */
            CHECK(c.hot_attached + c.hot_skipped == nwant && c.hot_attached >= nwant - 8 && c.hot_per_s > 0);
            CHECK(dbdir()->attach_count() + 8 >= nwant);                         /* (the list is every stored zone: a few of them are shadowed by the configuration and are registered but not in the table) */
            CHECK(dbdir()->counters(6) == grows1 && dbdir()->counters(5) == slots1);        /* (and it was not grown by them) */
            uint8_t out[1232];
            CHECK(ask_engine(&g_wctx, &g_cc, "www.wq5.test.", 1, out) > 12 && (out[3] & 0x0F) == 0);
        } else {
            dbreg_cache_set_limit(0);
            CHECK(c.hot_state == 3);                                                             /* (3: stopped at the high mark) */
            CHECK(nseen >= (int)(nwant / 4) && nseen <= (int)(nwant / 4) + 6 + 2);                   /* (the limit is looked at for every zone: each thread goes one zone past it at the most, and what was made is registered) */
            CHECK(c.hot_attached < nwant && dbdir()->attach_count() < nwant);
        }
        {
            zref_t zr;
            memset(&zr, 0, sizeof(zr));
            const int xv = store_view_id(st, KARIDNS_XFR_STORE_VIEW);
            CHECK(xv >= 0 && g_hot_xklen > 0);
            CHECK(!(dbdir()->find(xv, g_hot_xkey, (size_t)g_hot_xklen, &zr) && zr.el));          /* (the copy on the list was not attached as a zone) */
        }
        atomic_store(&db_store_test_hot_pending, false);
        atomic_store(&db_store_test_hot_stuck, false);
        db_store_test_hot_hook = NULL;
        db_store_stop();
        free(want);
        printf("%d checks, %d failed\n", g_checks, g_failed);
        return g_failed ? 1 : 0;
    }
    g_hot_delay_us = 3000;                                                      /* (a zone takes 3 ms to come: the list takes that long for each zone it has) */
    db_store_test_hot_hook = hot_order_hook;
    db_store_hot_start();
    /* the queries come first: a query for the zone at the end of the list is attached by its own request while the list is still being worked through */
    store_zone_t lz;
    char lname[300];
    store_read_lock();
    CHECK(store_zone_get(st, want[nwant - 1], &lz) == 0);
    store_read_unlock();
    snprintf(lname, sizeof(lname), "%s.", lz.name);
    for (int t = 0; t < 500 && atomic_load(&g_hot_nseen) < 2; t++) usleep(2000);
    CHECK(atomic_load(&g_hot_nseen) >= 2 && atomic_load(&g_hot_nseen) < (int)nwant - 1);        /* (it is running, and far from the end) */
    static wk_t wk;
    wk_init(&wk);
    wk_send(&wk, lname, 6);
    uint8_t got[1232];
    int glen = 0;
    CHECK(wk.w.n_tx == 1 || wk_wait_answer(&wk, got, &glen, 3000));              /* (the worker attached it itself, or a store thread did: not after the list) */
    db_store_counters(&c);
    CHECK_MSG(c.hot_state == 1 && atomic_load(&g_hot_nseen) < (int)nwant - 1, "the query for the last zone of the list was answered when the list had come to zone %d of %zu, state %llu", atomic_load(&g_hot_nseen), nwant,
              (unsigned long long)c.hot_state);                                    /* (before the list came to it) */
    wk_free(&wk);
    hot_wait_end();
    db_store_counters(&c);
    if (c.hot_state != 2 || atomic_load(&g_hot_nseen) != (int)nwant) printf("  hot: state %llu seen %d of %zu, attached %llu skipped %llu\n", (unsigned long long)c.hot_state, atomic_load(&g_hot_nseen), nwant, (unsigned long long)c.hot_attached, (unsigned long long)c.hot_skipped);
    printf("  hot: state %llu, attached %llu, skipped %llu of %zu zones, in memory %zu\n", (unsigned long long)c.hot_state, (unsigned long long)c.hot_attached, (unsigned long long)c.hot_skipped, nwant, dbdir()->attach_count());
    CHECK(c.hot_state == 2 && atomic_load(&g_hot_nseen) == (int)nwant);           /* (2: done) */
    bool inorder = true;
    for (size_t i = 0; i < nwant && i < 8192; i++) inorder = inorder && g_hot_seen[i] == want[i];
    CHECK(inorder);                                                              /* (in the order of the list) */
    CHECK(c.hot_attached + c.hot_skipped == nwant && c.hot_skipped >= 1);              /* (the zone that the query attached was in memory when the list came to it) */
    const size_t in_mem = dbdir()->attach_count();
    CHECK(in_mem + 8 >= nwant);                                                       /* (every zone of the list is in memory now, but the few that the configuration shadows, and the name servers' zones that an attach brings) */
    uint8_t out[1232];
    CHECK(ask_engine(&g_wctx, &g_cc, "www.wq5.test.", 1, out) > 12 && (out[3] & 0x0F) == 0);
    {
        zref_t zr;
        memset(&zr, 0, sizeof(zr));
        const int xv = store_view_id(st, KARIDNS_XFR_STORE_VIEW);
        CHECK(xv >= 0 && g_hot_xklen > 0);
        CHECK(!(dbdir()->find(xv, g_hot_xkey, (size_t)g_hot_xklen, &zr) && zr.el));              /* (the copy on the list was not attached as a zone: it is the skipped one besides the query's) */
        CHECK(c.hot_skipped >= 2);
    }
    db_store_test_hot_hook = NULL;
    db_store_stop();
    db_store_counters(&c);
    CHECK(c.hot_written == 2 && in_mem + 8 >= nwant);                                 /* (0.7 fix D: the two zones that a query was answered from, the one at the end of the list and wq5; the ones the list attached have none) */
    free(want);
    printf("%d checks, %d failed\n", g_checks, g_failed);
    return g_failed ? 1 : 0;
}

/* ---------------------------------------------------------------- 0.7 WP7b: the store protocol (the Backend's side of the loader's manifest and changes) */
/* The test is the loader of the store protocol: HELLO with features bit 0, a MANIFEST pass, CHANGES, and the answers to the Backend's FETCH_REQs on the fetch stream.  Phase 1 makes a first
 * fill, changes, a rename, deletes, a sweep, the mass-delete guard and its release by a forced pass, and ends without a clean stop (the process just exits: the store is recovered from its
 * journal); phase 2 is a new process on the same directory: the CONFIG carries the cursor and the identity, nothing is asked for except the work that was interrupted, only the changes after
 * the cursor are applied. */
#define PN 5000                                                         /* zones of the first fill */
static const char *g_pident = "ident-1";

static void pn_name(char *out, size_t cap, int i) { snprintf(out, cap, "m%04d.test.", i); }
static int pn_index(const char *name) { return name[0] == 'm' && name[1] >= '0' && name[1] <= '9' ? atoi(name + 1) : -1; }

static void p_batch_begin(int fd, kdb_enc_t *e, uint64_t id, int kind, uint64_t req) {
    kdb_enc_begin(e, KDB_T_BATCH_BEGIN);
    kdb_enc_u64(e, 1, id); kdb_enc_u8(e, 2, (uint8_t)kind); kdb_enc_u64(e, 3, 0);
    if (req) kdb_enc_u64(e, 4, req);
    kdb_enc_end(e);
    ch_send(fd, e);
}
static void p_manifest_begin(int fd, kdb_enc_t *e, uint64_t batch, uint64_t count, uint64_t cursor, bool valid) {
    kdb_enc_begin(e, KDB_T_MANIFEST_BEGIN);
    kdb_enc_u64(e, 1, batch); kdb_enc_u16(e, 2, g_pview); kdb_enc_u64(e, 3, count); kdb_enc_u64(e, 4, cursor); kdb_enc_u8(e, 5, valid ? 1 : 0);
    kdb_enc_bytes(e, 6, g_pident, strlen(g_pident)); kdb_enc_u32(e, 7, 0);
    kdb_enc_end(e);
    ch_send(fd, e);
}
typedef struct { int64_t sid; char name[64]; uint8_t kind; bool stamped; uint64_t gen, time; bool hold, has_serial; uint32_t serial; } pz_t;
static void p_manifest_page(int fd, kdb_enc_t *e, uint64_t batch, uint32_t page, const pz_t *z, int n) {
    kdb_enc_begin(e, KDB_T_MANIFEST);
    kdb_enc_u64(e, 1, batch); kdb_enc_u16(e, 2, g_pview); kdb_enc_u32(e, 3, page);
    for (int i = 0; i < n; i++) {
        kdb_enc_nest_begin(e, 4);
        kdb_enc_i64(e, 1, z[i].sid); kdb_enc_name(e, 2, z[i].name); kdb_enc_u8(e, 3, z[i].kind); kdb_enc_u64(e, 4, z[i].gen); kdb_enc_u64(e, 5, z[i].time);
        const uint8_t fl = (uint8_t)((z[i].stamped ? KDB_EF_STAMPED : 0) | (z[i].hold ? KDB_EF_HOLD : 0));
        if (fl) kdb_enc_u8(e, 6, fl);
        if (z[i].has_serial) kdb_enc_u32(e, 7, z[i].serial);
        kdb_enc_nest_end(e);
    }
    kdb_enc_end(e);
    ch_send(fd, e);
}
static void p_manifest_end(int fd, kdb_enc_t *e, uint64_t batch, uint64_t n, uint64_t skipped, uint64_t cursor, bool complete) {
    kdb_enc_begin(e, KDB_T_MANIFEST_END);
    kdb_enc_u64(e, 1, batch); kdb_enc_u16(e, 2, g_pview); kdb_enc_u64(e, 3, n); kdb_enc_u64(e, 4, skipped); kdb_enc_u64(e, 5, cursor); kdb_enc_u8(e, 6, 1);
    kdb_enc_bytes(e, 7, g_pident, strlen(g_pident)); kdb_enc_u8(e, 8, complete ? 1 : 0);
    kdb_enc_end(e);
    ch_send(fd, e);
}
/* a pass of a plain source (st_emit_listed(): KDB_MF_PLAIN, no cursor, no identity) */
static void p_plain_pass(int fd, kdb_enc_t *e, uint64_t batch, const pz_t *z, int n) {
    kdb_enc_begin(e, KDB_T_MANIFEST_BEGIN);
    kdb_enc_u64(e, 1, batch); kdb_enc_u16(e, 2, 0); kdb_enc_u64(e, 3, (uint64_t)n); kdb_enc_u64(e, 4, 0); kdb_enc_u8(e, 5, 0); kdb_enc_u32(e, 7, KDB_MF_PLAIN);
    kdb_enc_end(e);
    ch_send(fd, e);
    p_manifest_page(fd, e, batch, 0, z, n);
    kdb_enc_begin(e, KDB_T_MANIFEST_END);
    kdb_enc_u64(e, 1, batch); kdb_enc_u16(e, 2, 0); kdb_enc_u64(e, 3, (uint64_t)n); kdb_enc_u64(e, 4, 0); kdb_enc_u64(e, 5, 0); kdb_enc_u8(e, 6, 0); kdb_enc_u8(e, 8, 1);
    kdb_enc_end(e);
    ch_send(fd, e);
}
typedef struct { int64_t sid; uint8_t op; char name[400]; bool has_name; uint8_t kind; bool stamped; uint64_t gen, time; bool force, hold, has_serial; uint32_t serial; } pc_t;
static void p_changes(int fd, kdb_enc_t *e, uint64_t batch, uint64_t cursor, bool last, const pc_t *c, int n) {
    kdb_enc_begin(e, KDB_T_CHANGES);
    kdb_enc_u64(e, 1, batch); kdb_enc_u16(e, 2, g_pview); kdb_enc_u64(e, 3, cursor); kdb_enc_u8(e, 4, last ? 1 : 0); kdb_enc_bytes(e, 5, g_pident, strlen(g_pident));
    for (int i = 0; i < n; i++) {
        kdb_enc_nest_begin(e, 6);
        kdb_enc_i64(e, 1, c[i].sid); kdb_enc_u8(e, 2, c[i].op);
        if (c[i].has_name) kdb_enc_name(e, 3, c[i].name);
        if (c[i].op == KDB_CH_UPSERT) {
            kdb_enc_u8(e, 4, c[i].kind); kdb_enc_u64(e, 5, c[i].gen); kdb_enc_u64(e, 6, c[i].time);
            uint8_t fl = (uint8_t)((c[i].stamped ? KDB_EF_STAMPED : 0) | (c[i].force ? KDB_EF_FORCE : 0) | (c[i].hold ? KDB_EF_HOLD : 0));
            if (fl) kdb_enc_u8(e, 7, fl);
            if (c[i].has_serial) kdb_enc_u32(e, 8, c[i].serial);
        }
        kdb_enc_nest_end(e);
    }
    kdb_enc_end(e);
    ch_send(fd, e);
}
static void p_batch_end(int fd, kdb_enc_t *e, uint64_t id, uint32_t nz, uint32_t ndel) {
    kdb_enc_begin(e, KDB_T_BATCH_END);
    kdb_enc_u64(e, 1, id); kdb_enc_u32(e, 2, nz); kdb_enc_u32(e, 3, 0); kdb_enc_u32(e, 4, ndel);
    kdb_enc_end(e);
    ch_send(fd, e);
}
/* BATCH_RESULT of the batch (the answers of a store batch are only that) */
static bool p_result(ch_t *mainc, kdb_msg_t *m, int ms) {
    while (ch_next(mainc, m, ms)) {
        if (m->type == KDB_T_BATCH_RESULT) return true;
    }
    return false;
}

/* the versions the test's database has: serial of zone i (the body the loader sends) */
static uint32_t g_pserial[PN + 16];
static int g_pasked[PN + 16];                                           /* FETCH_REQs seen for zone i */
static int g_pprio[PN + 16];
static int64_t g_psid[PN + 16];
static int g_pother;                                                    /* requests for names that are not mNNNN */
static int g_ffl_shadow = -1; static int g_ffl_shadow2 = -1;                                           /* (review #279, 1) the zone of A1 whose body of the fill failed while the query's own request was on its way */
bool dbreg_test_loading(const char *view, const char *zone);   /* (dns_snapshot_rcu.c, KARIDNS_UNIT_TEST) */
static char g_pothername[16][64];

/* answer the FETCH_REQs that arrive within `ms` of silence (the loader of the store protocol: the body of every zone asked for); returns how many were answered.  skip: leave the answer out of
 * the zones with an index in [skip_lo, skip_hi) (an interrupted fill) */
static int g_pseen;                                                      /* FETCH_REQs that serve_fetches() read */
static int serve_fetches(ch_t *fetchc, int fd, kdb_enc_t *e, int ms, int skip_lo, int skip_hi) {
    int n = 0;
    kdb_msg_t m;
    while (ch_next(fetchc, &m, ms)) {
        if (m.type != KDB_T_FETCH_REQ) continue;
        g_pseen++;
        const kdb_fetch_req_t *r = &m.u.fetch_req;
        if (getenv("H3DBG")) fprintf(stderr, "FETCHREQ len=%zu [%.20s]" "\n", strlen(r->name), r->name);
        int i = pn_index(r->name);
        if (i < 0 || i >= PN + 16) {
            if (g_pother < 16) snprintf(g_pothername[g_pother], sizeof(g_pothername[0]), "%s", r->name);
            g_pother++;
            kdb_enc_begin(e, KDB_T_ZONE_FAILED);
            kdb_enc_u16(e, 1, r->view); kdb_enc_name(e, 2, r->name); kdb_enc_i64(e, 3, r->source_id); kdb_enc_str(e, 4, "no body in the test"); kdb_enc_u64(e, 5, r->request_id);
            kdb_enc_end(e);
            ch_send(fd, e);
            continue;
        }
        g_pasked[i]++;
        g_pprio[i] = r->priority;
        g_psid[i] = r->source_id;
        if (i >= skip_lo && i < skip_hi) continue;
        send_zone(fd, e, r->name, g_pserial[i] ? g_pserial[i] : 1, r->request_id, r->source_id);
        n++;
    }
    return n;
}

static int64_t p_sid(int i) { return 1000 + i; }

static void store_counts(store_t *st, uint64_t *known, uint64_t *stored) {
    store_stats_t ss;
    store_read_lock();
    store_stats(st, &ss);
    store_read_unlock();
    *known = ss.zones_known;
    *stored = ss.zones_stored;
}

static bool wait_stored(store_t *st, uint64_t want, int ms) {
    for (int t = 0; t < ms / 20; t++) {
        uint64_t k, s;
        store_counts(st, &k, &s);
        if (s == want && k == 0) return true;
        usleep(20000);
    }
    return false;
}

/* the process is about to end with no clean stop, and the next one goes on with the store: the first fill has no journal, and one that is cut off begins anew, so it has to be over and on disk */
static void fill_over(store_t *st) {
    for (int i = 0; i < 24000 && store_bulk_pending(st); i++) usleep(5000);
    CHECK_MSG(!store_bulk_pending(st), "the first fill is not over after 120 s: store_bulk %d", store_bulk(st));
}
/* `want` requests have to come: they are waited for (a silence says nothing of a thread that has no CPU), and the `ms` of silence after them show that no other one does */
static int serve_want(ch_t *fetchc, int fd, kdb_enc_t *e, int want, int ms, int skip_lo, int skip_hi) {
    const int seen = g_pseen;
    const int64_t end = mono_ms() + (g_no_answer ? CH_WINDOW_MS : ANSWER_WAIT_MS);
    int n = 0;
    while (g_pseen - seen < want && mono_ms() < end) n += serve_fetches(fetchc, fd, e, 50, skip_lo, skip_hi);
    if (g_pseen - seen < want) {
        printf("  %d request(s) of %d came\n", g_pseen - seen, want);
        g_no_answer = true;
    }
    return n + serve_fetches(fetchc, fd, e, ms, skip_lo, skip_hi);
}
/* the bodies are sent until `want` zones are stored and none is known only; then the same silence */
static int serve_stored(ch_t *fetchc, int fd, kdb_enc_t *e, store_t *st, uint64_t want, int ms) {
    const int64_t end = mono_ms() + (g_no_answer ? CH_WINDOW_MS : ANSWER_WAIT_MS);
    uint64_t k = 0, s = 0;
    int n = 0;
    while ((store_counts(st, &k, &s), s != want || k != 0) && mono_ms() < end) n += serve_fetches(fetchc, fd, e, 50, -1, -1);
    if (s != want || k != 0) {
        printf("  %llu zones stored, %llu known only (want %llu, 0)\n", (unsigned long long)s, (unsigned long long)k, (unsigned long long)want);
        g_no_answer = true;
    }
    return n + serve_fetches(fetchc, fd, e, ms, -1, -1);
}

static bool zrec(store_t *st, const char *name, store_zone_t *z) {
    store_read_lock();
    int vid = store_view_id(st, g_pvname);
    uint32_t zid = vid >= 0 ? store_find(st, (uint16_t)vid, name, strlen(name)) : STORE_NONE;
    bool ok = zid != STORE_NONE && store_zone_get(st, zid, z) == 0;
    store_read_unlock();
    return ok;
}


/* the zones listed by a full pass: every zone but the omitted ones; zone 30 is "m0030b" (renamed), zone 12 has no stamp (a row of the database without a state row) */
static bool g_renamed30;
static void p_zone(pz_t *z, int i) {
    memset(z, 0, sizeof(*z));
    z->sid = p_sid(i);
    if (i == 30 && g_renamed30) snprintf(z->name, sizeof(z->name), "m0030b.test.");
    else pn_name(z->name, sizeof(z->name), i);
    z->stamped = i != 12;
    z->gen = z->stamped ? g_pserial[i] : 0;
    z->time = z->stamped ? 10 * z->gen : 0;
}

static void full_pass(int fd, kdb_enc_t *e, uint64_t batch, const bool *omit, uint64_t cursor, bool complete) {
    static pz_t page[2048];
    int n = 0;
    uint32_t pg = 0;
    uint64_t total = 0;
    p_manifest_begin(fd, e, batch, PN, cursor, true);
    for (int i = 0; i < PN; i++) {
        if (omit && omit[i]) continue;
        p_zone(&page[n++], i);
        total++;
        if (n == 2048) {
            p_manifest_page(fd, e, batch, pg++, page, n);
            n = 0;
        }
    }
    if (n) p_manifest_page(fd, e, batch, pg++, page, n);
    p_manifest_end(fd, e, batch, total, 3, cursor, complete);
}

/* the cursor the store keeps for view "default": its value, the loader's identity after the configuration's 8 bytes */
static bool cursor_is(store_t *st, uint64_t want) {
    bool valid = false;
    uint64_t cur = 0;
    uint8_t id[STORE_IDENT_MAX];
    size_t il = 0;
    int vid = store_view_id(st, "default");
    if (vid < 0 || store_get_cursor(st, (uint16_t)vid, &valid, &cur, id, &il) != 0) return false;
    return valid && cur == want && il == 8 + strlen(g_pident) && memcmp(id + 8, g_pident, strlen(g_pident)) == 0;
}

static uint64_t zones_now(store_t *st) {
    uint64_t k, s;
    store_counts(st, &k, &s);
    return k + s;
}

static int count_asked(int lo, int hi) {
    int n = 0;
    for (int i = lo; i < hi; i++) n += g_pasked[i];
    return n;
}

static bool cursor_unset(store_t *st);
/* 0.7 fix 8, the queries come before the fill: a manifest pass of PN entries, each of which takes 100 us (a hook), is being worked through when a worker asks for a zone of it.  The request is
 * made when the pass has given the thread up (after the page it was in), not when the whole pass is done: the number of entries the thread had done when it sent the request is the measure
 * (without the yield the thread read and handled every page it had before it went to the requests: all PN). */
extern void (*db_ingest_test_fetch_req_hook)(const char *zone);
static _Atomic int g_pent;                                         /* entries of the pass done */
static _Atomic int g_pent_at_req = -1;                             /* ... when the request for m0000.test was sent */
static _Atomic int g_pent_push = -1;                               /* ... when the worker asked */
static void pent_hook(void) {
    int n = atomic_fetch_add(&g_pent, 1) + 1;
    if (n == 1000 && atomic_load(&g_pent_push) < 0) {
        atomic_store(&g_pent_push, n);
        (void)park_fetch_request(0, "default", "m0000.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL);
    }
    usleep(100);
}
static void preq_hook(const char *zone) {
    if (strcmp(zone, "m0000.test.") == 0 && atomic_load(&g_pent_at_req) < 0) atomic_store(&g_pent_at_req, atomic_load(&g_pent));
}

extern _Atomic int64_t g_ing_fetch_gone_ms __attribute__((weak));               /* ... a body that the loader does not send: 20 minutes (NULL address: a build without it) */
extern _Atomic uint32_t db_ingest_test_fill_max __attribute__((weak));          /* ... fewer bodies of the fill in flight than its limit (0: the limit) */
extern _Atomic int64_t db_ingest_test_fill_away_ms __attribute__((weak));       /* ... the time after which an unlogged first fill does not wait for a database that is away */
extern _Atomic int64_t g_ing_fetch_timeout_ms;                                 /* dns_db_ingest.c: 30 s, shortened where a test waits for it */
extern _Atomic int64_t g_ing_zone_stall_ms;                                    /* ... 120 s */
extern _Atomic int64_t db_store_test_tick_ms;                                  /* dns_db_store.c: when the ticker last looked for the end of an unlogged fill */
extern _Atomic int64_t db_store_test_bulk_short_max_ms __attribute__((weak));   /* dns_db_store.c: the time after which an unlogged first fill does not wait for a pass that ends complete (NULL address: a build without it) */
static int run_proto(int phase, const char *dir) {
    printf("[the store protocol: phase %d]\n", phase);
    char sdir[600];
    snprintf(sdir, sizeof(sdir), "%s/s", dir);
    static server_config_t cfg;
    char conf[2048];
    snprintf(conf, sizeof(conf),
             "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; store \"%s\"; store-mode map; "
             "store-threads 2; }; };\n"
             "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n", sdir);
    CHECK(parse_named_conf(conf, &cfg) == 0);
    atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
    rebuild_zone_db_from_config(&cfg, false);
    char msg[400];
    CHECK(db_store_frontend_open(&cfg.database, false, (uid_t)-1, (gid_t)-1, msg, sizeof(msg)) && db_store_dir_fd() >= 0);
    CHECK(db_store_start(&cfg) && db_store_enabled());
    store_t *st = db_store_handle();
    CHECK(st != NULL);
    CHECK(db_store_directory_wait() == (phase <= 1));                                 /* (0.7 fix 8: a store with no list of the zones waits for the first pass; one that has the cursor of an earlier run does not) */
    int a[2], f[2], cs[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, a) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, f) == 0 && socketpair(AF_UNIX, SOCK_SEQPACKET, 0, cs) == 0);
    int ends[3] = { a[1], f[1], cs[1] };
    for (int i = 0; i < 3; i++) fcntl(ends[i], F_SETFL, fcntl(ends[i], F_GETFL, 0) | O_NONBLOCK);
    park_register_worker(0, -1);
    CHECK(db_ingest_start(a[1], cs[1], f[1]));
    static ch_t mainc, fetchc;
    ch_init(&mainc, a[0], KDB_FROM_BACKEND);
    ch_init_fetch(&fetchc, f[0], KDB_FROM_BACKEND);
    kdb_enc_t e;
    kdb_enc_init(&e);
    kdb_msg_t m;
    park_key_t k;
    memset(&g_wctx, 0, sizeof(g_wctx));
    g_query_bg_fetch = no_bg_fetch;
    g_query_bg_attach = no_bg_fetch;
    for (int i = 0; i < PN + 16; i++) g_pserial[i] = 1;

    kdb_enc_begin(&e, KDB_T_HELLO);
    kdb_enc_u16(&e, 1, KDB_VERSION); kdb_enc_str(&e, 2, "test-loader"); kdb_enc_str(&e, 3, "sqlite3"); kdb_enc_u32(&e, 4, 4242); kdb_enc_u32(&e, 5, (phase > 0 ? (phase == 1 ? (KDB_FEAT_STORE | KDB_FEAT_LOOKUP) : KDB_FEAT_STORE) : 0) | KDB_FEAT_IMAGE); kdb_enc_u32(&e, 6, ZONE_IMAGE_VERSION);
    kdb_enc_end(&e);
    ch_send(a[0], &e);
    CHECK(ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_CONFIG);
    CHECK(m.u.config.store_proto == (phase > 0));
    {
        kdb_iter_t it;
        kdb_config_view_t cv;
        kdb_config_views(&m, &it);
        CHECK(kdb_config_views_next(&it, &cv));
        if (phase <= 1) {
            CHECK(!cv.has_cursor);                                       /* (a legacy loader gets none; a first fill has none) */
        } else {
            CHECK(cv.has_cursor && cv.cursor == 230 && cv.ident_len == strlen(g_pident) && memcmp(cv.ident, g_pident, cv.ident_len) == 0);
        }
    }
    CHECK(ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_DEBUG);
    if (phase == 0) {
        /* 0.7 (secondary store 2.2, 13): a server with a database block and secondaries: their copies are records of the reserved view of the same store (STORE_F_XFR), and none of the database's
         * walks sees them: the reconcile's scan (db_recon_scan(): not even a KNOWN copy is asked of the loader), the inventory, and the lookup of a name in a configured view */
        const int xv = xfr_store_vid();
        char xkey[XFR_KEY_MAX + 1], xkey2[XFR_KEY_MAX + 1];
        const int xkl = xfr_key_make("default", XFR_K_CONFIG, "sec.test.", xkey, sizeof(xkey)), xkl2 = xfr_key_make("default", XFR_K_CONFIG, "known.test.", xkey2, sizeof(xkey2));
        CHECK(xv >= 0 && xv == store_view_id(st, KARIDNS_XFR_STORE_VIEW) && xkl > 0 && xkl2 > 0);
        if (xv >= 0 && xkl > 0 && xkl2 > 0) {
            zone_image_t *ximg = zone_img("sec.test.", 3);
            xfr_state_t xs = { .kind = XFR_K_CONFIG, .identity = 1, .last_ok = 1 };
            store_meta_t xm;
            memset(&xm, 0, sizeof(xm));
            xm.flags = STORE_F_XFR;
            xm.serial = 3;
            xm.stamp_time = 1;
            xfr_state_encode(&xs, xm.digest);
            CHECK(ximg && store_put_ex(st, (uint16_t)xv, xkey, (size_t)xkl, &xm, ximg, ximg->total_size, STORE_PUT_NO_DEGRADE, NULL) == 0);
            zone_image_free(ximg);
            xm.serial = 4;                                                   /* a KNOWN copy (a scrub or a bad image made it so): the reconcile's scan asks the loader for KNOWN records */
            CHECK(store_set_known(st, (uint16_t)xv, xkey2, (size_t)xkl2, &xm, NULL) == 0);
            uint32_t cur = 0;
            db_scan_item_t it;
            int items = 0, rc;
            while ((rc = db_recon_scan(&cur, 64, false, &it)) != 0)
                if (rc == 1) items++;
            CHECK_MSG(items == 0, "db_recon_scan() gave %d item(s) of a store that holds only secondaries' copies", items);
            zref_t zr;
            memset(&zr, 0, sizeof(zr));
            const int dsid = store_view_id(st, "default");
            CHECK(dsid >= 0);
            CHECK(!dbdir()->find(dsid, "sec.test", 8, &zr) && !dbdir()->find(dsid, xkey, (size_t)xkl, &zr));      /* (the name of a copy is no name of a configured view, and its key is none) */
            CHECK(dbdir()->counters(0) == 0 && dbdir()->counters(1) == 0 && dbdir()->counters(2) == 0);      /* (no zone of the database: the copies are not counted with them) */
        }
        /* the loader that does not offer the protocol gets the inventory as before: INVENTORY_REQ is answered (an inventory of the store: empty) */
        kdb_enc_begin(&e, KDB_T_INVENTORY_REQ);
        kdb_enc_end(&e);
        ch_send(a[0], &e);
        bool end = false;
        uint64_t inv_n = 0;
        while (!end && ch_next(&mainc, &m, ANSWER_WAIT_MS)) {
            if (m.type == KDB_T_INVENTORY) inv_n += m.u.inventory.n_entries;
            end = m.type == KDB_T_INVENTORY_END;
        }
        CHECK(end);
        CHECK(inv_n == 0 && m.u.inventory_end.n_zones == 0);            /* (the copies are not in the inventory: an inventory with them would tell the loader of zones that it does not have) */
        CHECK(!ch_next(&fetchc, &m, 200));
        goto done;
    }
    uint64_t kn, sd;
    const int vid = store_view_id(st, "default");
    CHECK(vid >= 0);

    if (phase == 1) {
        CHECK(!ch_next(&fetchc, &m, 200));                               /* an empty store has nothing to ask for */
        {   /* 0.8 K6: starting, and the first pass of the view is what it waits for (the store protocol: the engine's gate stays off, the store's lookup is what covers the names) */
            db_start_info_t si;
            db_ingest_start_info(&si);
            CHECK(si.state == KARIDNS_DB_STATE_STARTING && db_ingest_starting() && !si.batch_ended && si.pending_views == 1 && strcmp(si.pending, "default") == 0);
            CHECK(db_store_pending_views(NULL, 0) == 1 && !atomic_load(&g_db_start_gate));
            char tiny[4];
            CHECK(db_store_pending_views(tiny, sizeof(tiny)) == 1 && strcmp(tiny, "def") == 0);        /* (cut at the size) */
            {   /* a view that the configuration in force no longer takes zones from ("database none;") leaves the condition although the store still lists its pass as pending (nothing clears the bit) */
                static server_config_t cfg_none;
                char conf2[2048];
                snprintf(conf2, sizeof(conf2),
                         "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; store \"%s\"; store-mode map; store-threads 2; }; };\n"
                         "view \"default\" { match-clients { any; }; database none; zone \"static.test\" { type master; }; };\n", sdir);
                CHECK(parse_named_conf(conf2, &cfg_none) == 0);
                atomic_store_explicit(&g_config_db.active, &cfg_none, memory_order_release);
                CHECK(db_store_directory_wait() && db_store_pending_views(NULL, 0) == 0);
                char none[8] = "x";
                CHECK(db_store_pending_views(none, sizeof(none)) == 0 && none[0] == '\0');
                atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
                CHECK(db_store_pending_views(NULL, 0) == 1);
            }
            {   /* L2: a view that the configuration in force has and the store does not know yet (a reload added it while the start lasts) counts as waiting for its first pass, whatever dir_pending says */
                static server_config_t cfg_new;
                char conf3[2048];
                snprintf(conf3, sizeof(conf3),
                         "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; store \"%s\"; store-mode map; store-threads 2; }; };\n"
                         "view \"default\" { match-clients { 127.0.0.1; }; };\n"
                         "view \"added\" { match-clients { any; }; database-file \"/nonexistent/added.db\"; };\n", sdir);
                CHECK(parse_named_conf(conf3, &cfg_new) == 0);
                atomic_store_explicit(&g_config_db.active, &cfg_new, memory_order_release);
                char names[64];
                CHECK(db_store_pending_views(names, sizeof(names)) == 2 && strcmp(names, "default, added") == 0);
                atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
                CHECK(db_store_pending_views(NULL, 0) == 1);
            }
            {   /* condition 1 without condition 2: the loader's startup batch has ended and the first pass of the view has not listed its zones: still starting (a new view of a reload, a loader that sent no pass) */
                p_batch_begin(a[0], &e, 900, KDB_BATCH_STARTUP, 0);
                p_batch_end(a[0], &e, 900, 0, 0);
                CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS));
                usleep(300000);                                                            /* (the loop of the ingest thread looks every 100 ms while it starts) */
                db_start_info_t sb;
                db_ingest_start_info(&sb);
                CHECK(sb.state == KARIDNS_DB_STATE_STARTING && sb.batch_ended && sb.pending_views == 1 && db_ingest_starting());
            }
        }

        /* -- A0. the lookup of a name (0.7, FETCH_REQ mode 2) while the first pass has not listed the zones: the loader (this test) answers on the fetch stream, which a pass does not hold up */
        {
            CHECK(db_store_view_pending(vid) && !db_store_view_pending(vid + 1) && !db_store_view_pending(-1));          /* (the view's list of zones is not complete) */
            CHECK(db_ingest_lookup_ready());
            const uint64_t zid_sid = 777000;
            /* a zone is found: recorded as a MANIFEST entry would (KNOWN, with its stamp), and the worker's query for the name is woken (not failed) */
            drain_wakes();
            CHECK(park_fetch_request(0, "default", "www.late.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_LOOKUP));
            CHECK(ch_next(&fetchc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_FETCH_REQ && m.u.fetch_req.mode == KDB_FETCH_LOOKUP && strcmp(m.u.fetch_req.name, "www.late.test.") == 0 &&
                  m.u.fetch_req.priority == KDB_FETCH_PRIO_QUERY && m.u.fetch_req.source_id == 0 && !m.u.fetch_req.has_range);
            const uint64_t rid = m.u.fetch_req.request_id;
            CHECK(park_fetch_request(0, "default", "www.late.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_LOOKUP));     /* (the same name again: one request on the stream) */
            CHECK(!ch_next(&fetchc, &m, 300));
            CHECK(lk_stats().same_name == 1 && lk_stats().in_flight == 1 && park_places_used() == 1);       /* (the duplicate took nothing: one place, for the request that is out) */
            kdb_enc_begin(&e, KDB_T_LOOKUP_RESULT);
            kdb_enc_u64(&e, 1, rid + 1000); kdb_enc_u16(&e, 2, 0); kdb_enc_u8(&e, 3, 0);      /* (an answer of no request is discarded; the stream goes on) */
            kdb_enc_end(&e);
            ch_send(f[0], &e);
            kdb_enc_begin(&e, KDB_T_LOOKUP_RESULT);
            kdb_enc_u64(&e, 1, rid); kdb_enc_u16(&e, 2, 0); kdb_enc_u8(&e, 3, 1);
            kdb_enc_i64(&e, 4, (int64_t)zid_sid); kdb_enc_name(&e, 5, "late.test."); kdb_enc_u8(&e, 6, KDB_ZK_PRIMARY); kdb_enc_u64(&e, 7, 5); kdb_enc_u64(&e, 8, 6); kdb_enc_u8(&e, 9, KDB_EF_STAMPED);
            kdb_enc_end(&e);
            ch_send(f[0], &e);
            CHECK(wake_for("www.late.test.", &k, 5000) && !k.failed && !k.retry);
            CHECK(lk_are(0, 0, -1, 2000));
            {
                store_zone_t lz;
                CHECK(zrec(st, "late.test", &lz) && lz.state == STORE_STATE_KNOWN && lz.source_id == (int64_t)zid_sid && lz.stamp_gen == 5 && lz.stamp_time == 6);
                zref_t zr;
                CHECK(zref_of("late.test.", &zr) && zr.entry == NULL && zr.zid != ZREF_NOZID && zr.zstate == ZREF_ST_KNOWN);      /* (the query is looked up again: the zone is there, to be read) */
                CHECK(db_recon_delete("default", (int64_t)zid_sid, NULL) == 1);       /* (not a zone of the pass that follows: the scan of the wanted bodies would ask for its body) */
            }
            /* a loader that announced no KDB_FEAT_LOOKUP_BODY is asked in mode 2 (above) and a body that it sends after the answer all the same is no part of the request (it ended with the answer): thrown away, and
             * the stream goes on.  Mode 3 is never sent to it. */
            {
                const uint64_t bad0 = lk_stats().bad_body;
                send_zone(f[0], &e, "late.test.", 3, rid, (int64_t)zid_sid);
                usleep(300000);
                CHECK(!in_memory("late.test.") && lk_stats().body_inline == 0 && lk_stats().bad_body == bad0);
            }
            /* no zone has the name: nothing is recorded; the query is woken, and answered as for any name that is not served */
            drain_wakes();
            CHECK(park_fetch_request(0, "default", "nothing.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_LOOKUP));
            CHECK(ch_next(&fetchc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_FETCH_REQ && m.u.fetch_req.mode == KDB_FETCH_LOOKUP && strcmp(m.u.fetch_req.name, "nothing.test.") == 0);
            kdb_enc_begin(&e, KDB_T_LOOKUP_RESULT);
            kdb_enc_u64(&e, 1, m.u.fetch_req.request_id); kdb_enc_u16(&e, 2, 0); kdb_enc_u8(&e, 3, 0);
            kdb_enc_end(&e);
            ch_send(f[0], &e);
            CHECK(wake_for("nothing.test.", &k, 5000) && !k.failed && !k.retry);
            CHECK(lk_are(0, 0, -1, 2000));
            {
                zref_t zr;
                CHECK(!zref_of("nothing.test.", &zr));
            }
            /* a loader that names a zone that does not enclose the name (or the root) is not believed: nothing is recorded, the query is woken */
            for (int bad = 0; bad < 2; bad++) {
                drain_wakes();
                CHECK(park_fetch_request(0, "default", "www.evil.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_LOOKUP));
                CHECK(ch_next(&fetchc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, "www.evil.test.") == 0);
                kdb_enc_begin(&e, KDB_T_LOOKUP_RESULT);
                kdb_enc_u64(&e, 1, m.u.fetch_req.request_id); kdb_enc_u16(&e, 2, 0); kdb_enc_u8(&e, 3, 1);
                kdb_enc_i64(&e, 4, 888000 + bad); kdb_enc_name(&e, 5, bad ? "." : "other.test."); kdb_enc_u8(&e, 6, KDB_ZK_PRIMARY); kdb_enc_u64(&e, 7, 1); kdb_enc_u64(&e, 8, 1);
                kdb_enc_end(&e);
                ch_send(f[0], &e);
                CHECK(wake_for("www.evil.test.", &k, 5000) && k.failed);              /* (a loader that cannot be believed: the lookup failed, the queries are told "not ready") */
                CHECK(lk_are(0, 0, -1, 2000));
                store_zone_t lz;
                CHECK(!zrec(st, "other.test", &lz));
            }
            /* a database error (ZONE_FAILED with the request id) fails the lookup: the queries are woken with "failed" (their workers drop them, 0.7 first-fill latency: no SERVFAIL while data is being loaded), and nothing is recorded */
            drain_wakes();
            CHECK(park_fetch_request(0, "default", "x.fail.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_LOOKUP));
            CHECK(ch_next(&fetchc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, "x.fail.test.") == 0);
            kdb_enc_begin(&e, KDB_T_ZONE_FAILED);
            kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, "x.fail.test."); kdb_enc_i64(&e, 3, 0); kdb_enc_str(&e, 4, "looking up the zone of a name: the database is busy"); kdb_enc_u64(&e, 5, m.u.fetch_req.request_id);
            kdb_enc_end(&e);
            ch_send(f[0], &e);
            CHECK(wake_for("x.fail.test.", &k, 5000) && k.failed);
            CHECK(lk_are(0, 0, -1, 2000));
            /* a name the stream cannot carry (a request of a worker is checked before it is sent: a name the loader's decoder refuses would close the stream) is woken without a request */
            drain_wakes();
            CHECK(park_fetch_request(0, "default", "No.Dot", KDB_FETCH_PRIO_QUERY, KDB_FETCH_LOOKUP));
            CHECK(wake_for("No.Dot", &k, 5000) && !k.failed && !ch_next(&fetchc, &m, 200));
            CHECK(lk_are(0, 0, -1, 2000));
            /* a view the configuration does not have: no request */
            drain_wakes();
            CHECK(park_fetch_request(0, "noview", "a.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_LOOKUP));
            usleep(300000);                                                                   /* (woken by the name of that view: wake_for() looks at "default" only) */
            CHECK(places_are(0, 2000) && !ch_next(&fetchc, &m, 200));
            /* a request that the loader does not answer ends as a failure of the lookup: the query is woken, the place is given back */
            drain_wakes();
            g_ing_fetch_timeout_ms = 300;
            CHECK(park_fetch_request(0, "default", "slow.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_LOOKUP));
            CHECK(ch_next(&fetchc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, "slow.test.") == 0);
            CHECK(wake_for("slow.test.", &k, 12000) && k.failed);
            g_ing_fetch_timeout_ms = 30000;
            CHECK(places_are(0, 2000) && lk_stats().failed >= 1);
            /* the worker's side (udp_one(): lookup_wanted(), udp_park_lookup()): a query for a name of a zone the pass has not listed is parked for the lookup, not refused; the zone that is found is read as any zone
             * that the store knows without a body, and the query is answered from it */
            {
                static wk_t lw;
                wk_init(&lw);
                uint8_t lgot[1232];
                int llen = 0;
                drain_wakes();
                wk_send(&lw, "late2.test.", 6);                                             /* (SOA) */
                CHECK(lw.w.n_tx == 0 && lw.table.nwait == 1 && lw.table.nlook == 1 && places_are(1, 2000));
                CHECK(ch_next(&fetchc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_FETCH_REQ && m.u.fetch_req.mode == KDB_FETCH_LOOKUP && strcmp(m.u.fetch_req.name, "late2.test.") == 0);
                kdb_enc_begin(&e, KDB_T_LOOKUP_RESULT);
                kdb_enc_u64(&e, 1, m.u.fetch_req.request_id); kdb_enc_u16(&e, 2, 0); kdb_enc_u8(&e, 3, 1);
                kdb_enc_i64(&e, 4, 777100); kdb_enc_name(&e, 5, "late2.test."); kdb_enc_u8(&e, 6, KDB_ZK_PRIMARY); kdb_enc_u64(&e, 7, 1); kdb_enc_u64(&e, 8, 1); kdb_enc_u8(&e, 9, KDB_EF_STAMPED);
                kdb_enc_end(&e);
                ch_send(f[0], &e);
                bool got_req = false;
                for (int t = 0; t < 2500 && !got_req; t++) {                                  /* (the wake-up: the worker looks the query up again and parks it for the zone that is known now) */
                    rcu_aux_read_lock();
                    park_service(&lw.w, -1);
                    rcu_aux_read_unlock();
                    got_req = ch_next(&fetchc, &m, 2);
                }
                CHECK(got_req && m.type == KDB_T_FETCH_REQ && m.u.fetch_req.mode == KDB_FETCH_FULL && strcmp(m.u.fetch_req.name, "late2.test.") == 0 && m.u.fetch_req.source_id == 777100);
                send_zone(f[0], &e, "late2.test.", 3, m.u.fetch_req.request_id, 777100);
                CHECK(wk_wait_answer(&lw, lgot, &llen, 5000) && llen > 12 && (lgot[3] & 0x0F) == 0 && (lgot[2] & 0x04) != 0);        /* (NOERROR, authoritative) */
                CHECK(places_are(0, 2000) && lw.table.nwait == 0 && lw.table.nlook == 0);
                CHECK(db_recon_delete("default", 777100, NULL) == 1);
                /* (0.7 review R2 db-store#1) force_fetch bit cleared on delete / zid reuse and preserved on rg_flush */
                {
                    db_recon_entry_t re1 = { .source_id = 777101, .name = "ff-old.test.", .stamped = true, .gen = 1, .time = 100, .force = true };
                    uint32_t z1 = STORE_NONE, z2 = STORE_NONE;
                    CHECK(db_recon_apply("default", &re1, &z1) == DBR_NEW && z1 != STORE_NONE);
                    CHECK(db_recon_delete("default", 777101, NULL) == 1);
                    db_recon_entry_t re2 = { .source_id = 777102, .name = "ff-new.test.", .stamped = true, .gen = 1, .time = 100, .force = false };
                    CHECK(db_recon_apply("default", &re2, &z2) == DBR_NEW && z2 != STORE_NONE);
                    CHECK(!db_store_fetch_forced_take("default", "ff-new.test."));
                    CHECK(db_recon_delete("default", 777102, NULL) == 1);
                    db_recon_entry_t re3 = { .source_id = 777103, .name = "ff-batch.test.", .stamped = true, .gen = 1, .time = 100, .force = true };
                    int r3 = DBR_ERROR;
                    uint32_t z3 = STORE_NONE;
                    db_recon_apply_n("default", &re3, 1, &r3, &z3);
                    CHECK(r3 == DBR_NEW && z3 != STORE_NONE);
                    CHECK(db_store_fetch_forced_take("default", "ff-batch.test."));
                    CHECK(!db_store_fetch_forced_take("default", "ff-batch.test."));
                    CHECK(db_recon_delete("default", 777103, NULL) == 1);
                }
                /* no zone: the query is refused when the answer comes (the normal answer for a name that is not served) */
                wk_send(&lw, "nothing2.test.", 1);
                CHECK(lw.w.n_tx == 0 && lw.table.nwait == 1);
                CHECK(ch_next(&fetchc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_FETCH_REQ && m.u.fetch_req.mode == KDB_FETCH_LOOKUP && strcmp(m.u.fetch_req.name, "nothing2.test.") == 0);
                kdb_enc_begin(&e, KDB_T_LOOKUP_RESULT);
                kdb_enc_u64(&e, 1, m.u.fetch_req.request_id); kdb_enc_u16(&e, 2, 0); kdb_enc_u8(&e, 3, 0);
                kdb_enc_end(&e);
                ch_send(f[0], &e);
                CHECK(wk_wait_answer(&lw, lgot, &llen, 5000) && (lgot[3] & 0x0F) == 5);          /* (REFUSED) */
                CHECK(places_are(0, 2000) && lw.table.nwait == 0);
                /* the same name asked twice by one worker is one request (the second query joins the first), and a DS query asks for the parent of its name */
                wk_send(&lw, "dup.nothing2.test.", 1);
                wk_send(&lw, "dup.nothing2.test.", 1);
                CHECK(lw.w.n_tx == 0 && lw.table.nwait == 2 && lw.table.nlook == 2 && places_are(1, 2000));
                CHECK(ch_next(&fetchc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, "dup.nothing2.test.") == 0);
                CHECK(!ch_next(&fetchc, &m, 200));
                kdb_enc_begin(&e, KDB_T_LOOKUP_RESULT);
                kdb_enc_u64(&e, 1, m.u.fetch_req.request_id); kdb_enc_u16(&e, 2, 0); kdb_enc_u8(&e, 3, 0);
                kdb_enc_end(&e);
                ch_send(f[0], &e);
                CHECK(wk_wait_answer(&lw, lgot, &llen, 5000) && (lgot[3] & 0x0F) == 5);
                CHECK(wk_wait_answer(&lw, lgot, &llen, 5000) && (lgot[3] & 0x0F) == 5 && lw.table.nwait == 0);
                wk_send(&lw, "ds.nothing3.test.", 43);
                CHECK(lw.table.nwait == 1);
                CHECK(ch_next(&fetchc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, "nothing3.test.") == 0);        /* (the zone of a DS is the parent's) */
                kdb_enc_begin(&e, KDB_T_LOOKUP_RESULT);
                kdb_enc_u64(&e, 1, m.u.fetch_req.request_id); kdb_enc_u16(&e, 2, 0); kdb_enc_u8(&e, 3, 0);
                kdb_enc_end(&e);
                ch_send(f[0], &e);
                CHECK(wk_wait_answer(&lw, lgot, &llen, 5000) && (lgot[3] & 0x0F) == 5);
                /* many lookups at once (the old window of 32 is gone): none is refused for the lack of a place; the ones that get no place now wait for one (fetch-concurrency 16, the lookups may hold 12 of them) and
                 * the query is parked all the same, answered when its lookup is */
                {
                    enum { NLK = 40 };
                    drain_wakes();
                    for (int i = 0; i < NLK; i++) {
                        char nm[64];
                        snprintf(nm, sizeof(nm), "w%d.many.test.", i);
                        wk_send(&lw, nm, 1);
                    }
                    CHECK(lw.w.n_tx == 0 && lw.table.nwait == NLK && lw.table.nlook == NLK);
                    int got = 0;
                    uint64_t rids[NLK];
                    while (got < NLK && ch_next(&fetchc, &m, got < 12 ? ANSWER_WAIT_MS : 300)) {
                        if (m.type != KDB_T_FETCH_REQ || m.u.fetch_req.mode != KDB_FETCH_LOOKUP) break;
                        rids[got++] = m.u.fetch_req.request_id;
                    }
                    printf("  (%d of %d lookups were sent at once; the others wait for a place)\n", got, NLK);
                    CHECK(got >= 4 && got <= 12);                                                    /* (a share of the places: not all, not none) */
                    CHECK(lk_are((uint32_t)got, (uint64_t)got, NLK - got, 2000));
                    for (int i = 0; i < got; i++) {                                                    /* (each answer frees its place at once; the next request goes out) */
                        kdb_enc_begin(&e, KDB_T_LOOKUP_RESULT);
                        kdb_enc_u64(&e, 1, rids[i]); kdb_enc_u16(&e, 2, 0); kdb_enc_u8(&e, 3, 0);
                        kdb_enc_end(&e);
                        ch_send(f[0], &e);
                    }
                    int more = 0;
                    while (more < NLK - got && ch_next(&fetchc, &m, 3000) && m.type == KDB_T_FETCH_REQ) {      /* (the queue goes out as the places come back) */
                                                kdb_enc_begin(&e, KDB_T_LOOKUP_RESULT);
                        kdb_enc_u64(&e, 1, m.u.fetch_req.request_id); kdb_enc_u16(&e, 2, 0); kdb_enc_u8(&e, 3, 0);
                        kdb_enc_end(&e);
                        ch_send(f[0], &e);
                        more++;
                    }
                    CHECK(got + more == NLK);
                    int refused = 0;
                    while (refused < NLK && wk_wait_answer(&lw, lgot, &llen, 5000) && (lgot[3] & 0x0F) == 5) refused++;
                    CHECK(refused == NLK && lw.table.nwait == 0 && lw.table.nlook == 0);                /* (REFUSED when the zone is not there, as for any name: never for the lack of a place) */
                    CHECK(lk_are(0, 0, 0, 3000) && lk_stats().none >= (uint64_t)NLK);
                }
                park_free(&lw.table);
            }
        }

        /* -- A. the first fill: a pass.  BATCH_RESULT comes when the entries are recorded, the bodies follow.  A worker asks for a zone of the pass while it is being worked through (the hooks): the thread
         *       gives the stream up for the request after the page it is in, it does not finish the pass first */
        db_recon_test_entry_hook = pent_hook;
        db_ingest_test_fetch_req_hook = preq_hook;
        p_batch_begin(a[0], &e, 1, KDB_BATCH_STARTUP, 0);
        full_pass(a[0], &e, 1, NULL, 77, true);
        p_batch_end(a[0], &e, 1, PN, 0);
        CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS) && m.u.batch_result.n_applied == PN && m.u.batch_result.n_rejected == 0);
        db_recon_test_entry_hook = NULL;
        db_ingest_test_fetch_req_hook = NULL;
        CHECK(!db_store_directory_wait());                                              /* (the pass has ended: every zone is listed) */
        {                                                                               /* 0.8 K6: the startup batch has ended and no view waits for its pass any more: ready, and the zones without a body yet are "filling" */
            db_start_info_t si;
            for (int i = 0; i < 100; i++) {
                db_ingest_start_info(&si);
                if (si.state == KARIDNS_DB_STATE_READY) break;
                usleep(50000);
            }
            CHECK(si.state == KARIDNS_DB_STATE_READY && si.batch_ended && si.pending_views == 0 && si.pending[0] == '\0' && db_store_pending_views(NULL, 0) == 0 && !db_ingest_starting());
        }
        {                                                                               /* once the pass has ended an unknown name is refused at once: nothing is parked, no lookup is asked for */
            static wk_t lw2;
            wk_init(&lw2);
            uint8_t g2[1232];
            const uint64_t lk0 = lk_stats().asked;
            wk_send(&lw2, "after.nothing5.test.", 1);
            CHECK(lw2.w.n_tx == 1 && lw2.table.nwait == 0 && wk_get(&lw2, g2) > 12 && (g2[3] & 0x0F) == 5 && lk_stats().asked == lk0);
            park_free(&lw2.table);
        }
        {
            const int at = atomic_load(&g_pent_at_req), pushed = atomic_load(&g_pent_push);
            printf("  the request of a worker, made at entry %d of %d, was sent at entry %d\n", pushed, PN, at);
            CHECK(pushed == 1000 && at >= pushed && at < PN - 1500);                       /* (after the page it was in: 2048; not at the end of the pass: 5000) */
        }
        store_counts(st, &kn, &sd);
        CHECK(kn == PN && sd == 0);                                      /* (no body has come: the loader is not answering yet) */
        CHECK(cursor_is(st, 77));                                        /* (the cursor is kept once the entries are recorded) */
        {
            store_zone_t z;
            CHECK(zrec(st, "m0010.test", &z) && z.state == STORE_STATE_KNOWN && z.source_id == p_sid(10) && z.stamp_gen == 1 && z.stamp_time == 10);
            zref_t zr;
            CHECK(zref_of("m4000.test.", &zr) && zr.entry == NULL && zr.zid != ZREF_NOZID && zr.zstate == ZREF_ST_KNOWN);      /* (the name index is complete: the zone is known) */
        }
        /* -- A1. the queries come first, and the fill has a share of its own (0.7 fix 8): forty queries ask for zones of the pass; the loader answers the requests of the fill at once and the
         *        requests of the queries not at all.  Every place of fetch-concurrency (16) is the queries' (0.7 first-fill latency: the fill takes none), and the fill goes on (before 0.7 fix 8 it was held back while
         *        a query waited, and the loader saw the 8 requests it had had before the queries came and no more) */
        drain_wakes();
        {
            enum { NQ1 = 40 };
            typedef struct { char name[24]; uint64_t id; int64_t sid; uint8_t prio; } req1_t;
            static req1_t rq1[64];
            static req1_t held[600];
            int nheld = 0;
            int nrq1 = 0, nq = 0, nb = 0, fill_asked = 0;
            int first_q_after = -1;                                                         /* (the fill's requests read before the first request of a query) */
            for (int i = 0; i < NQ1; i++) {
                char zn[24];
                pn_name(zn, sizeof(zn), 2000 + i);
                CHECK(park_fetch_request(0, "default", zn, KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
            }
            struct timespec t0, t1;
            int64_t el_ms = 0;
            clock_gettime(CLOCK_MONOTONIC, &t0);
            do {
                if (ch_next(&fetchc, &m, 20) && m.type == KDB_T_FETCH_REQ) {
                    const int zi = pn_index(m.u.fetch_req.name);
                    CHECK_MSG(zi >= 0 && zi < PN, "a request for %s (mode %d)", m.u.fetch_req.name, (int)m.u.fetch_req.mode);
                    if (m.u.fetch_req.priority == KDB_FETCH_PRIO_QUERY && first_q_after < 0) first_q_after = nb;
                    if (m.u.fetch_req.priority == KDB_FETCH_PRIO_QUERY) {
                        if (nrq1 < 64) {
                            req1_t *q = &rq1[nrq1++];
                            snprintf(q->name, sizeof(q->name), "%s", m.u.fetch_req.name);
                            q->id = m.u.fetch_req.request_id;
                            q->sid = m.u.fetch_req.source_id;
                            q->prio = m.u.fetch_req.priority;
                        }
                        nq++;
                    } else {
                        nb++;
                        if (zi >= 0 && zi < PN && nb > 300 && nheld < (int)(sizeof(held) / sizeof(held[0]))) {      /* (0.7 first-fill latency: the fill keeps 256 in flight; past 300 its bodies are held back, so that
                                                                                                                            most zones stay known without a body for the cases below; answered after the loop) */
                            req1_t *h = &held[nheld++];
                            snprintf(h->name, sizeof(h->name), "%s", m.u.fetch_req.name);
                            h->id = m.u.fetch_req.request_id;
                            h->sid = m.u.fetch_req.source_id;
                            h->prio = m.u.fetch_req.priority;
                        } else if (zi >= 0 && zi < PN) {
                            g_pasked[zi]++;
                            g_pprio[zi] = m.u.fetch_req.priority;
                            g_psid[zi] = m.u.fetch_req.source_id;
                            send_zone(f[0], &e, m.u.fetch_req.name, g_pserial[zi] ? g_pserial[zi] : 1, m.u.fetch_req.request_id, m.u.fetch_req.source_id);
                        }
                    }
                }
                clock_gettime(CLOCK_MONOTONIC, &t1);
                el_ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
                /* (600 ms at least; then on, at most 15 s, until what the checks below need has come: the 16 requests of the queries and a few held bodies of the fill (dzi, hzi, h2i).  The ingest
                 * thread of a loaded CI VM (FreeBSD 14.4, four tests at once) had issued 1 request of a query and 80 of the fill in the 600 ms; the same on main under load, flake row of PR #412) */
            } while (el_ms < 600 || ((nq < 16 || nb < 100 || nheld < 4) && el_ms < 15000));
            fill_asked = nb;
            printf("  40 queries waiting, none answered: %d requests of queries, %d of the fill in %lld ms (places used %u; the first request of a query was read after %d of the fill)\n", nq,
                   fill_asked, (long long)el_ms, park_places_used(), first_q_after);
            CHECK(nq == 16 && park_places_used() == 16);                                   /* (0.7 first-fill latency: every place is the queries'; the fill takes none) */
            CHECK(fill_asked >= 100);                                                      /* (the fill went on: its fetches are answered and made again, whatever waits) */
            /* (review #279, D) every place is taken: a query for a zone whose body of the fill is on its way waits in the wait queue (the zone's claim held); the fill's body fails (busy): the
             * query is not dropped for it, its own request is made when a place is free (answered in the loop of case 1 below) */
            {
                int dzi = nheld - 1;
                while (dzi >= 0 && pn_index(held[dzi].name) >= 2000 && pn_index(held[dzi].name) < 2000 + NQ1) dzi--;
                CHECK(dzi >= 0);
                if (dzi >= 0) {
                    req1_t dz = held[dzi];
                    held[dzi] = held[--nheld];
                    drain_wakes();
                    CHECK(park_fetch_request(0, "default", dz.name, KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
                    const uint64_t dkey = park_claim_key("default", dz.name);
                    for (int t = 0; t < 300 && !park_claim_held(dkey); t++) usleep(10000);
                    CHECK_MSG(park_claim_held(dkey), "the query for %s does not wait in the queue (places used %u)", dz.name, park_places_used());
                    kdb_enc_begin(&e, KDB_T_ZONE_FAILED);
                    kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, dz.name); kdb_enc_i64(&e, 3, dz.sid); kdb_enc_str(&e, 4, KDB_FETCH_BUSY_REASON); kdb_enc_u64(&e, 5, dz.id);
                    kdb_enc_end(&e);
                    ch_send(f[0], &e);
                    CHECK_MSG(!wake_for(dz.name, &k, 400), "the failed body of the fill woke (dropped) the queued queries of %s (failed=%d retry=%d)", dz.name, (int)k.failed, (int)k.retry);
                    g_ffl_shadow2 = pn_index(dz.name);
                }
            }
            for (int i = 0; i < nrq1; i++) {                                                  /* (the queries are answered now) */
                const int zi = pn_index(rq1[i].name);
                CHECK(zi >= 0 && zi < PN);
                g_pasked[zi]++;
                g_pprio[zi] = rq1[i].prio;
                g_psid[zi] = rq1[i].sid;
                send_zone(f[0], &e, rq1[i].name, g_pserial[zi] ? g_pserial[zi] : 1, rq1[i].id, rq1[i].sid);
            }
            /* (review #279, 1) a query for a zone whose body of the fill is on its way makes its own request; the fill's body fails (the loader is busy): the queries of the zone are not dropped
             * for it, the zone stays the query's (LOADING), and the query's own body answers them.  (C) A second zone the same way whose body of the fill comes: it wakes the queries at once
             * (they are answered from it, not after their own read), and the query's own body that comes after it is dropped as unchanged */
            int hzi = nheld - 1, h2i;                                                        /* (held bodies of zones no query of A1 asks for: 2000..2039 are the queries') */
            while (hzi >= 0 && pn_index(held[hzi].name) >= 2000 && pn_index(held[hzi].name) < 2000 + NQ1) hzi--;
            h2i = hzi - 1;
            while (h2i >= 0 && pn_index(held[h2i].name) >= 2000 && pn_index(held[h2i].name) < 2000 + NQ1) h2i--;
            CHECK(hzi >= 0 && h2i >= 0);
            if (hzi >= 0 && h2i >= 0) {
                req1_t hzc = held[hzi], h2c = held[h2i];
                held[hzi] = held[--nheld];                                                   /* (hzi > h2i: h2i stays where it is) */
                held[h2i] = held[--nheld];
                req1_t *hz = &hzc;
                const int zz = pn_index(hz->name), z2 = pn_index(h2c.name);
                drain_wakes();
                CHECK(park_fetch_request(0, "default", hz->name, KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
                CHECK(park_fetch_request(0, "default", h2c.name, KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
                uint64_t qid = 0, q2id = 0;
                int64_t qsid = 0, q2sid = 0;
                struct timespec u0, u1;
                clock_gettime(CLOCK_MONOTONIC, &u0);
                do {                                                                             /* (the queries' own requests come; the fill's others are answered meanwhile) */
                    if (ch_next(&fetchc, &m, 20) && m.type == KDB_T_FETCH_REQ) {
                        const int zi = pn_index(m.u.fetch_req.name);
                        if (zi == zz && m.u.fetch_req.priority == KDB_FETCH_PRIO_QUERY) {
                            qid = m.u.fetch_req.request_id;
                            qsid = m.u.fetch_req.source_id;
                        } else if (zi == z2 && m.u.fetch_req.priority == KDB_FETCH_PRIO_QUERY) {
                            q2id = m.u.fetch_req.request_id;
                            q2sid = m.u.fetch_req.source_id;
                        } else if (zi >= 0 && zi < PN && m.u.fetch_req.priority == KDB_FETCH_PRIO_QUERY) {        /* (the other queries of A1 that waited for a place: answered, so the places go round) */
                            g_pasked[zi]++;
                            g_pprio[zi] = m.u.fetch_req.priority;
                            g_psid[zi] = m.u.fetch_req.source_id;
                            send_zone(f[0], &e, m.u.fetch_req.name, g_pserial[zi] ? g_pserial[zi] : 1, m.u.fetch_req.request_id, m.u.fetch_req.source_id);
                        } else if (zi >= 0 && zi < PN && nheld < (int)(sizeof(held) / sizeof(held[0]))) {    /* (held back with the others: answered after the loop) */
                            req1_t *h = &held[nheld++];
                            snprintf(h->name, sizeof(h->name), "%s", m.u.fetch_req.name);
                            h->id = m.u.fetch_req.request_id;
                            h->sid = m.u.fetch_req.source_id;
                            h->prio = m.u.fetch_req.priority;
                        }
                    }
                    clock_gettime(CLOCK_MONOTONIC, &u1);
                } while ((qid == 0 || q2id == 0) && (u1.tv_sec - u0.tv_sec) * 1000 + (u1.tv_nsec - u0.tv_nsec) / 1000000 < 3000);
                CHECK_MSG(qid != 0 && q2id != 0, "no request of the query for %s (%d) or %s (%d), whose bodies of the fill are on their way", hz->name, qid != 0, h2c.name, q2id != 0);
                /* (C) the fill's body of z2 comes first: the queries are woken by it */
                g_pasked[z2]++;
                g_pprio[z2] = h2c.prio;
                g_psid[z2] = h2c.sid;
                send_zone(f[0], &e, h2c.name, g_pserial[z2] ? g_pserial[z2] : 1, h2c.id, h2c.sid);
                CHECK_MSG(wake_for(h2c.name, &k, 3000) && !k.failed && !k.retry, "the body of the fill that came did not wake the queries of %s", h2c.name);
                if (q2id) send_zone(f[0], &e, h2c.name, g_pserial[z2] ? g_pserial[z2] : 1, q2id, q2sid);      /* (the query's own body after it: dropped as unchanged) */
                kdb_enc_begin(&e, KDB_T_ZONE_FAILED);                                            /* (the fill's body: the loader was busy) */
                kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, hz->name); kdb_enc_i64(&e, 3, hz->sid); kdb_enc_str(&e, 4, KDB_FETCH_BUSY_REASON); kdb_enc_u64(&e, 5, hz->id);
                kdb_enc_end(&e);
                ch_send(f[0], &e);
                CHECK_MSG(!wake_for(hz->name, &k, 400), "the failed body of the fill woke the queries of %s (failed=%d retry=%d)", hz->name, (int)k.failed, (int)k.retry);
                CHECK(dbreg_test_loading("default", hz->name));                                    /* (the zone is still the query's: LOADING, its element of the fetch is kept) */
                if (qid) {
                    g_pasked[zz]++;
                    g_pprio[zz] = KDB_FETCH_PRIO_QUERY;
                    g_psid[zz] = qsid;
                    send_zone(f[0], &e, hz->name, g_pserial[zz] ? g_pserial[zz] : 1, qid, qsid);
                    CHECK(wake_for(hz->name, &k, 5000) && !k.failed && !k.retry);              /* (the query's own body answers it) */
                }
                g_ffl_shadow = zz;
            }
            for (int i = 0; i < nheld; i++) {                                                 /* (and the bodies of the fill that were held back) */
                const int zi = pn_index(held[i].name);
                g_pasked[zi]++;
                g_pprio[zi] = held[i].prio;
                g_psid[zi] = held[i].sid;
                send_zone(f[0], &e, held[i].name, g_pserial[zi] ? g_pserial[zi] : 1, held[i].id, held[i].sid);
            }
        }
        /* a query for a zone that is known and has no body goes to the fetch queue (priority 0, with the domain id) and is answered */
        drain_wakes();
        CHECK(park_fetch_request(0, "default", "m4000.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
        int n = serve_stored(&fetchc, f[0], &e, st, PN, 1500);           /* (review #279, 1: the fill's round with a body that failed is made again after 5 s) */
        CHECK(n > 0);                                                  /* (the rest of the fill: what A1 answered is not in the count; wait_stored() and `bad` below check that every zone came, once) */
        CHECK(wake_for("m4000.test.", &k, 5000) && !k.failed && !k.retry);
        CHECK(g_pprio[4000] == 0 && g_psid[4000] == p_sid(4000));       /* (asked for by the query, and with the id the record holds) */
        CHECK(g_pprio[1000] == KDB_FETCH_PRIO_BACKGROUND && g_psid[1000] == p_sid(1000));
        CHECK(wait_stored(st, PN, 30000));
        {
            uint8_t out[1232];
            int rl = ask_engine(&g_wctx, &g_cc, "www.m4000.test.", 1, out);
            CHECK(rl > 12 && (out[3] & 0x0F) == 0 && ((out[6] << 8) | out[7]) == 1);
            store_zone_t z;
            CHECK(zrec(st, "m0010.test", &z) && z.state == STORE_STATE_STORED && z.serial == 1 && z.stamp_gen == 1 && z.stamp_time == 10 && !(z.flags & STORE_F_STALE));
        }
        int bad = 0;
        for (int i = 0; i < PN; i++) bad += g_pasked[i] != 1 && !((i == g_ffl_shadow || i == g_ffl_shadow2) && g_pasked[i] == 2);   /* (review #279, 1: the zone whose fill body failed may be asked again by the fill's next round) */
        CHECK(bad == 0);                                                 /* (every zone was asked for once) */

        /* -- B. changes: a new stamp, the same stamp, an unstamped zone, a forced one, deletes by id and by name, a rename */
        memset(g_pasked, 0, sizeof(g_pasked));
        g_pserial[10] = 2;
        g_pserial[12] = 7;
        pc_t c[8];
        memset(c, 0, sizeof(c));
        c[0] = (pc_t){ .sid = p_sid(10), .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = 2, .time = 20 };  pn_name(c[0].name, sizeof(c[0].name), 10);
        c[1] = (pc_t){ .sid = p_sid(11), .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = 1, .time = 10 };  pn_name(c[1].name, sizeof(c[1].name), 11);
        c[2] = (pc_t){ .sid = p_sid(12), .op = KDB_CH_UPSERT, .has_name = true, .stamped = false };                       pn_name(c[2].name, sizeof(c[2].name), 12);
        c[3] = (pc_t){ .sid = p_sid(20), .op = KDB_CH_DELETE };
        c[4] = (pc_t){ .sid = p_sid(21), .op = KDB_CH_DELETE, .has_name = true };                                           pn_name(c[4].name, sizeof(c[4].name), 21);
        c[5] = (pc_t){ .sid = p_sid(30), .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = 1, .time = 10 };  snprintf(c[5].name, sizeof(c[5].name), "m0030b.test.");
        c[6] = (pc_t){ .sid = p_sid(13), .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = 1, .time = 10, .force = true };  pn_name(c[6].name, sizeof(c[6].name), 13);
        CHECK(!in_memory("m0010.test.") || evict_zone("m0010.test."));   /* (0.7 M3: a body of the fill is not attached by itself; the zone whose stamp changes is out of memory: its NOTIFY is queued when the new body is installed, as for a summary before) */
        { char nv[64], nz[300]; while (dbreg_notify_pop(nv, sizeof(nv), nz, sizeof(nz))) {} }
        p_batch_begin(a[0], &e, 2, KDB_BATCH_AUTO, 0);
        p_changes(a[0], &e, 2, 90, true, c, 7);
        p_batch_end(a[0], &e, 2, 5, 2);
        { bool pr = p_result(&mainc, &m, ANSWER_WAIT_MS); if (!pr || m.u.batch_result.n_applied != 4) printf("  B: got=%d applied=%u unchanged=%u rejected=%u deleted=%u\n", pr, m.u.batch_result.n_applied, m.u.batch_result.n_unchanged, m.u.batch_result.n_rejected, m.u.batch_result.n_deleted); CHECK(pr && m.u.batch_result.n_applied == 4 && m.u.batch_result.n_unchanged == 1 && m.u.batch_result.n_deleted == 2); }
        CHECK(serve_want(&fetchc, f[0], &e, 4, 700, -1, -1) == 4);
        CHECK(g_pasked[10] == 1 && g_pasked[11] == 0 && g_pasked[12] == 1 && g_pasked[13] == 1 && g_pasked[30] == 1 && count_asked(0, PN) == 4);
        {
            char nv[64], nz[300];
            bool m10 = false;
            for (int t = 0; t < 100 && !m10; t++) {
                while (dbreg_notify_pop(nv, sizeof(nv), nz, sizeof(nz))) { if (strcmp(nz, "m0010.test.") == 0) m10 = true; }
                if (!m10) usleep(20000);
            }
            CHECK(m10);                                                  /* (the NOTIFY of a zone that changed while it was out of memory is queued) */
        }
        CHECK(wait_stored(st, PN - 2, 10000));
        {
            store_zone_t z;
            CHECK(zrec(st, "m0010.test", &z) && z.state == STORE_STATE_STORED && z.serial == 2 && z.stamp_gen == 2 && z.stamp_time == 20 && !(z.flags & STORE_F_STALE));
            CHECK(zrec(st, "m0011.test", &z) && z.serial == 1 && z.stamp_gen == 1);
            CHECK(zrec(st, "m0012.test", &z) && z.serial == 7 && z.stamp_gen == 0 && z.stamp_time == 0);
            CHECK(!zrec(st, "m0020.test", &z) && !zrec(st, "m0021.test", &z) && !zrec(st, "m0030.test", &z));       /* (deleted by id, by name; renamed) */
            CHECK(zrec(st, "m0030b.test", &z) && z.source_id == p_sid(30) && z.state == STORE_STATE_STORED);
            zref_t zr;
            CHECK(!zref_of("m0020.test.", &zr) && !zref_of("m0030.test.", &zr) && zref_of("m0030b.test.", &zr));
        }
        CHECK(cursor_is(st, 90));
        g_renamed30 = true;

        /* -- C. a pass that finds the same versions asks for nothing (but the zone that has no stamp, which is always asked for) */
        memset(g_pasked, 0, sizeof(g_pasked));
        static bool omit[PN];
        memset(omit, 0, sizeof(omit));
        omit[20] = omit[21] = true;                                      /* (gone from the database) */
        p_batch_begin(a[0], &e, 3, KDB_BATCH_FULL, 0);
        full_pass(a[0], &e, 3, omit, 100, true);
        p_batch_end(a[0], &e, 3, PN - 2, 0);
        CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS) && m.u.batch_result.n_deleted == 0);
        (void)serve_want(&fetchc, f[0], &e, 1, 700, -1, -1);
        CHECK(count_asked(0, PN) == 1 && g_pasked[12] == 1);
        CHECK(zones_now(st) == PN - 2 && cursor_is(st, 100));

        /* -- D. a pass that does not list 200 zones (4 percent): they are deleted */
        memset(omit, 0, sizeof(omit));
        omit[20] = omit[21] = true;
        for (int i = 100; i < 300; i++) omit[i] = true;
        memset(g_pasked, 0, sizeof(g_pasked));
        p_batch_begin(a[0], &e, 4, KDB_BATCH_FULL, 0);
        full_pass(a[0], &e, 4, omit, 110, true);
        p_batch_end(a[0], &e, 4, PN - 202, 0);
        CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS) && m.u.batch_result.n_deleted == 200);
        (void)serve_fetches(&fetchc, f[0], &e, 500, -1, -1);
        CHECK(zones_now(st) == PN - 202 && cursor_is(st, 110));
        {
            store_zone_t z;
            CHECK(!zrec(st, "m0100.test", &z) && !zrec(st, "m0299.test", &z) && zrec(st, "m0300.test", &z));
        }

        /* -- E. the mass-delete guard: a pass that does not list 1600 zones (32 percent) deletes nothing, keeps the cursor, and says so */
        memset(omit, 0, sizeof(omit));
        omit[20] = omit[21] = true;
        for (int i = 100; i < 300; i++) omit[i] = true;
        for (int i = 1000; i < 2600; i++) omit[i] = true;
        p_batch_begin(a[0], &e, 5, KDB_BATCH_FULL, 0);
        full_pass(a[0], &e, 5, omit, 120, true);
        p_batch_end(a[0], &e, 5, PN - 202 - 1600, 0);
        CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS) && m.u.batch_result.n_deleted == 0);
        CHECK(zones_now(st) == PN - 202);                                /* (nothing was deleted) */
        {
            store_zone_t z;
            CHECK(zrec(st, "m1500.test", &z) && z.state == STORE_STATE_STORED);
            db_recon_status_t rs;
            db_recon_status(&rs);
            CHECK(rs.guard_views == 1 && rs.guard_unlisted == 1600 && strcmp(rs.guard_view, "default") == 0);
            static char kv[STORE_STATUS_OUT_MAX];
            CHECK(store_status_format(kv, sizeof(kv), STORE_FMT_KV, NULL) > 0);
            CHECK(strstr(kv, "store.recon.guard.held_views=1") != NULL && strstr(kv, "store.recon.guard.unlisted=1600") != NULL && strstr(kv, "store.recon.guard.release=\"karictl reload -force\"") != NULL);
        }
        CHECK(cursor_unset(st));                                         /* (not advanced: it is made invalid, so that a restart makes a pass again; L7) */
        /* changes while the guard holds: the cursor stays unset too */
        p_batch_begin(a[0], &e, 6, KDB_BATCH_AUTO, 0);
        c[0] = (pc_t){ .sid = p_sid(11), .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = 1, .time = 10 };  pn_name(c[0].name, sizeof(c[0].name), 11);
        p_changes(a[0], &e, 6, 130, true, c, 1);
        p_batch_end(a[0], &e, 6, 1, 0);
        CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS));
        CHECK(cursor_unset(st));

        /* -- F. the operator's `karictl reload -force` is a pass the guard does not hold back */
        uint64_t rid = db_ingest_reload(true, NULL, NULL, true);
        CHECK(rid > 0);
        bool got = false;
        while (!got && ch_next(&mainc, &m, ANSWER_WAIT_MS)) got = m.type == KDB_T_RELOAD_REQ;
        CHECK(got && m.u.reload_req.request_id == rid && m.u.reload_req.scope == 0 && m.u.reload_req.force == 1);
        p_batch_begin(a[0], &e, 7, KDB_BATCH_FULL, rid);
        full_pass(a[0], &e, 7, omit, 200, true);
        p_batch_end(a[0], &e, 7, PN - 202 - 1600, 0);
        CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS) && m.u.batch_result.n_deleted == 1600);
        CHECK(zones_now(st) == PN - 202 - 1600);
        {
            store_zone_t z;
            db_recon_status_t rs;
            db_recon_status(&rs);
            CHECK(!zrec(st, "m1500.test", &z) && zrec(st, "m0999.test", &z) && zrec(st, "m2600.test", &z));
            CHECK(rs.guard_views == 0 && rs.swept == 1600);
        }
        CHECK(cursor_is(st, 200));

        /* -- G. a pass the loader could not finish (complete = 0) deletes nothing and keeps no cursor */
        memset(omit, 1, sizeof(omit));
        p_batch_begin(a[0], &e, 8, KDB_BATCH_FULL, 0);
        full_pass(a[0], &e, 8, omit, 300, false);
        p_batch_end(a[0], &e, 8, 0, 0);
        CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS));
        CHECK(zones_now(st) == PN - 202 - 1600 && cursor_is(st, 200));

        /* -- H. a secondary zone: a record that only remembers it (no query finds it), asked for once, again when its stamp changes */
        g_pother = 0;
        memset(c, 0, sizeof(c));
        c[0] = (pc_t){ .sid = 9001, .op = KDB_CH_UPSERT, .has_name = true, .kind = KDB_ZK_SECONDARY, .stamped = true, .gen = 1, .time = 5 };  snprintf(c[0].name, sizeof(c[0].name), "sec1.test.");
        p_batch_begin(a[0], &e, 9, KDB_BATCH_AUTO, 0);
        p_changes(a[0], &e, 9, 210, true, c, 1);
        p_batch_end(a[0], &e, 9, 1, 0);
        CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS));
        (void)serve_want(&fetchc, f[0], &e, 1, 700, -1, -1);
        CHECK(g_pother == 1 && strcmp(g_pothername[0], "sec1.test.") == 0);
        {
            store_zone_t z;
            zref_t zr;
            CHECK(zrec(st, "sec1.test", &z) && (z.flags & STORE_F_NONSTORE) && z.state == STORE_STATE_KNOWN);
            CHECK(!zref_of("sec1.test.", &zr));                          /* (a heap zone: the store's index does not show it to a query) */
        }
        p_batch_begin(a[0], &e, 10, KDB_BATCH_AUTO, 0);
        p_changes(a[0], &e, 10, 215, true, c, 1);                       /* (the same stamp) */
        p_batch_end(a[0], &e, 10, 1, 0);
        CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS));
        (void)serve_fetches(&fetchc, f[0], &e, 500, -1, -1);
        CHECK(g_pother == 1);
        c[0].gen = 2;
        p_batch_begin(a[0], &e, 11, KDB_BATCH_AUTO, 0);
        p_changes(a[0], &e, 11, 216, true, c, 1);                       /* (a new stamp) */
        p_batch_end(a[0], &e, 11, 1, 0);
        CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS));
        (void)serve_want(&fetchc, f[0], &e, 1, 700, -1, -1);
        CHECK(g_pother == 2);

        /* -- H2. karictl reload <zone>: the loader marks the entry of a one-zone reload FORCE; without `force` the stamp decides (a zone that did not change is "unchanged" and is not read, BATCH_RESULT
         * comes at once), with `force` the body is read and BATCH_RESULT, which the loader waits for, is held until it is installed */
        {
            db_reload_result_t rr;
            memset(&rr, 0, sizeof(rr));
            memset(g_pasked, 0, sizeof(g_pasked));
            uint64_t r1 = db_ingest_reload(false, "default", "m0300.test.", false);
            CHECK(r1 > 0);
            bool got1 = false;
            while (!got1 && ch_next(&mainc, &m, ANSWER_WAIT_MS)) got1 = m.type == KDB_T_RELOAD_REQ;
            CHECK(got1 && m.u.reload_req.request_id == r1 && m.u.reload_req.scope == 1 && m.u.reload_req.force == 0);
            pc_t c1[1];
            memset(c1, 0, sizeof(c1));
            c1[0] = (pc_t){ .sid = p_sid(300), .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = 1, .time = 10, .force = true };
            pn_name(c1[0].name, sizeof(c1[0].name), 300);
            p_batch_begin(a[0], &e, 20, KDB_BATCH_ZONE, r1);
            p_changes(a[0], &e, 20, 0, false, c1, 1);
            p_batch_end(a[0], &e, 20, 1, 0);
            CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS) && m.u.batch_result.n_unchanged == 1 && m.u.batch_result.n_applied == 0);
            bool have = false;
            for (int t = 0; t < 200 && !have; t++) { have = db_ingest_reload_result(&rr); if (!have) usleep(10000); }
            CHECK(have && rr.id == r1 && rr.ok && strstr(rr.text, "unchanged, serial 1") != NULL);
            CHECK(!ch_next(&fetchc, &m, 200));                           /* (nothing was read) */
            uint64_t r2 = db_ingest_reload(false, "default", "m0300.test.", true);
            CHECK(r2 > 0);
            bool got2 = false;
            while (!got2 && ch_next(&mainc, &m, ANSWER_WAIT_MS)) got2 = m.type == KDB_T_RELOAD_REQ;
            CHECK(got2 && m.u.reload_req.request_id == r2 && m.u.reload_req.force == 1);
            p_batch_begin(a[0], &e, 21, KDB_BATCH_ZONE, r2);
            p_changes(a[0], &e, 21, 0, false, c1, 1);
            p_batch_end(a[0], &e, 21, 1, 0);
            CHECK(!p_result(&mainc, &m, 300));                           /* (the answer waits for the body) */
            {                                                            /* (the body of m0300 is asked for once; it may wait for a place behind the lookups the section above left: served until it comes, at most 10 s) */
                int nf = 0, w = 0;
                const int64_t t0 = mono_ms();
                for (; w < 20 && g_pasked[300] == 0; w++) nf += serve_fetches(&fetchc, f[0], &e, 500, -1, -1);
                const int64_t dt = mono_ms() - t0;
                CHECK_MSG(g_pasked[300] == 1, "m0300 asked %d times, %d bodies sent in %lld ms (%d windows)", g_pasked[300], nf, (long long)dt, w);
                if (nf != 1 || dt > 1000) printf("  (the body of m0300 was asked for after %lld ms, with %d other bodies sent first)\n", (long long)dt, nf - 1);
            }
            CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS) && m.u.batch_result.n_applied == 1);
            have = false;
            for (int t = 0; t < 200 && !have; t++) { have = db_ingest_reload_result(&rr); if (!have) usleep(10000); }
            CHECK(have && rr.id == r2 && rr.ok && strstr(rr.text, "serial 1") != NULL && strstr(rr.text, "applied") != NULL);
        }

        /* -- H3. the root zone, which the store cannot name: no record; the Backend asks for the body like a secondary zone's (it becomes a zone of the heap directory), counts it
         * (store.zones.nonstore), asks again only for a new stamp, and does not keep the cursor of the view while it has one.  A name of over 255 bytes of text (escapes) can be neither stored nor keyed by
         * the heap directory: it is refused (rejected), as before */
        {
            char longn[400];                                              /* (5 labels of 30 dots written as escapes: 300 bytes of text, 156 on the wire: over the 255 the store and the directory key) */
            longn[0] = '\0';
            for (int j = 0; j < 5; j++) {
                for (int k = 0; k < 30; k++) strcat(longn, "\\.");
                strcat(longn, ".");
            }
            memset(c, 0, sizeof(c));
            c[0] = (pc_t){ .sid = 9100, .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = 1, .time = 5 };  snprintf(c[0].name, sizeof(c[0].name), ".");
            c[1] = (pc_t){ .sid = 9101, .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = 1, .time = 5 };  snprintf(c[1].name, sizeof(c[1].name), "%s", longn);
            g_pother = 0;
            p_batch_begin(a[0], &e, 30, KDB_BATCH_AUTO, 0);
            p_changes(a[0], &e, 30, 220, true, c, 2);
            p_batch_end(a[0], &e, 30, 2, 0);
            CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS) && m.u.batch_result.n_applied == 1 && m.u.batch_result.n_rejected == 1);
            (void)serve_want(&fetchc, f[0], &e, 1, 700, -1, -1);
            {
                store_zone_t z;
                db_recon_status_t rs;
                db_recon_status(&rs);
                CHECK(g_pother == 1);
                CHECK(strcmp(g_pothername[0], ".") == 0);
                CHECK(rs.nonstore == 1);
                CHECK(!zrec(st, "", &z));                                /* (no record) */
            }
            CHECK(cursor_is(st, 216));                                   /* (not advanced while the view has such a zone) */
            p_batch_begin(a[0], &e, 31, KDB_BATCH_AUTO, 0);
            p_changes(a[0], &e, 31, 221, true, c, 2);                    /* (the same stamps: not asked for again) */
            p_batch_end(a[0], &e, 31, 2, 0);
            CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS));
            (void)serve_fetches(&fetchc, f[0], &e, 400, -1, -1);
            CHECK(g_pother == 1);
            c[0].gen = 2;
            p_batch_begin(a[0], &e, 32, KDB_BATCH_AUTO, 0);
            p_changes(a[0], &e, 32, 222, true, c, 1);                    /* (a new stamp of the root zone) */
            p_batch_end(a[0], &e, 32, 1, 0);
            CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS));
            (void)serve_want(&fetchc, f[0], &e, 1, 700, -1, -1);
            CHECK(g_pother == 2);
            c[0] = (pc_t){ .sid = 9100, .op = KDB_CH_DELETE };                /* (by source id: the loader has no name for a zone whose row is gone) */
            c[1] = (pc_t){ .sid = 9101, .op = KDB_CH_DELETE };
            p_batch_begin(a[0], &e, 33, KDB_BATCH_AUTO, 0);
            p_changes(a[0], &e, 33, 223, true, c, 2);                    /* (the refused zone is not known: nothing to delete) */
            p_batch_end(a[0], &e, 33, 0, 2);
            CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS) && m.u.batch_result.n_deleted == 1);
            {
                db_recon_status_t rs;
                db_recon_status(&rs);
                CHECK(rs.nonstore == 0);
            }
            CHECK(cursor_is(st, 223));                                   /* (no such zone: the cursor goes on) */
        }

        /* -- I. work that is interrupted: three zones change and the loader does not answer; the process ends as if it were killed */
        memset(g_pasked, 0, sizeof(g_pasked));
        memset(c, 0, sizeof(c));
        for (int j = 0; j < 3; j++) {
            c[j] = (pc_t){ .sid = p_sid(500 + j), .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = 5, .time = 50 };
            pn_name(c[j].name, sizeof(c[j].name), 500 + j);
        }
        g_pserial[500] = g_pserial[501] = g_pserial[502] = 5;
        fill_over(st);                                                       /* (before the three requests that get no answer: a fill that goes on waits for them) */
        p_batch_begin(a[0], &e, 12, KDB_BATCH_AUTO, 0);
        p_changes(a[0], &e, 12, 230, true, c, 3);
        p_batch_end(a[0], &e, 12, 3, 0);
        CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS));
        (void)serve_want(&fetchc, f[0], &e, 3, 700, 500, 503);          /* (the three requests are read and not answered) */
        CHECK(g_pasked[500] == 1 && g_pasked[501] == 1 && g_pasked[502] == 1);
        {
            store_zone_t z;
            CHECK(zrec(st, "m0500.test", &z) && z.state == STORE_STATE_STORED && (z.flags & STORE_F_STALE) && z.serial == 1 && z.stamp_gen == 5);     /* (the old image serves, the new stamp is the wanted one) */
        }
        CHECK(cursor_is(st, 230));
        db_store_batch_end();
        printf("%d checks, %d failed\n", g_checks, g_failed);
        fflush(stdout);
        test_exit(g_failed ? 1 : 0);                                         /* (no clean stop: the next start recovers the store from its journal) */
    }

    /* -- phase 2: a new process on the same store.  The CONFIG carried the cursor (230) and the identity.  Nothing is listed again: only the interrupted work is asked for, and the changes after the cursor are applied */
    store_counts(st, &kn, &sd);
    CHECK(sd == PN - 202 - 1600 && kn == 1);                              /* (the zones, and the secondary's record) */
    CHECK(cursor_is(st, 230));
    CHECK(attach_by_worker("m0700.test.", &k) == 1);                     /* (the loader has said nothing: the zone comes from the store alone) */
    for (int i = 0; i < PN + 16; i++) g_pserial[i] = 1;
    g_pserial[500] = g_pserial[501] = g_pserial[502] = 5;
    g_pother = 0;
    int answered = serve_want(&fetchc, f[0], &e, 4, 1500, -1, -1);
    CHECK(answered == 3 && g_pasked[500] == 1 && g_pasked[501] == 1 && g_pasked[502] == 1 && count_asked(0, PN) == 3);      /* (the three zones whose bodies were not here, nothing else) */
    CHECK(g_pother == 1 && strcmp(g_pothername[0], "sec1.test.") == 0);  /* (and the secondary zone, once per run) */
    {
        store_zone_t z;
        CHECK(zrec(st, "m0500.test", &z) && z.state == STORE_STATE_STORED && z.serial == 5 && !(z.flags & STORE_F_STALE));
    }
    memset(g_pasked, 0, sizeof(g_pasked));
    {
        pc_t c[2];
        memset(c, 0, sizeof(c));
        c[0] = (pc_t){ .sid = p_sid(600), .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = 9, .time = 90 };  pn_name(c[0].name, sizeof(c[0].name), 600);
        g_pserial[600] = 9;
        p_batch_begin(a[0], &e, 1, KDB_BATCH_STARTUP, 0);
        p_changes(a[0], &e, 1, 240, true, c, 1);
        p_batch_end(a[0], &e, 1, 1, 0);
        CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS) && m.u.batch_result.n_applied == 1);
        CHECK(serve_want(&fetchc, f[0], &e, 1, 700, -1, -1) == 1 && g_pasked[600] == 1 && count_asked(0, PN) == 1);
        store_zone_t z;
        CHECK(zrec(st, "m0600.test", &z) && z.serial == 9 && z.stamp_gen == 9);
        CHECK(cursor_is(st, 240));
    }
    {
        /* the report of one zone asks the server whether it is in memory (store.zone.attached), and the scan of the wanted bodies is put back for a zone whose body could not be fetched */
        static char zr[STORE_STATUS_OUT_MAX];
        CHECK(store_status_format(zr, sizeof(zr), STORE_FMT_KV, "m0600.test") > 0 && strstr(zr, "store.zone.attached=") != NULL && strstr(zr, "store.zone.resident=") != NULL && strstr(zr, "store.zone.att_claim=") != NULL && strstr(zr, "store.zone.fetch_claim=") != NULL);
        db_recon_status_t fs;
        db_recon_status(&fs);
        CHECK(db_store_filling() == (fs.known_now > 0 && (fs.active || fs.in_flight > 0)));      /* (a first fill: zones without an image and a pass or the fetch of their bodies running) */
        db_recon_scan_retry(7);
        db_recon_scan_retry(0xF0000001u);
        /* a view that the store did not know when it was opened (the configuration was reloaded with a new view) is added by its first zone, and its identity is noted */
        db_recon_entry_t re;
        memset(&re, 0, sizeof(re));
        re.source_id = 900001;
        re.name = "newview.test.";
        re.kind = KDB_ZK_PRIMARY;
        re.stamped = true;
        re.gen = 1;
        re.time = 1;
        uint32_t zid = STORE_NONE;
        const int vr = db_recon_change("viewb", &re, &zid);
        CHECK(vr >= 0 && store_view_id(st, "viewb") >= 0);
    }
done:
    printf("%d checks, %d failed\n", g_checks, g_failed);
    fflush(stdout);
    test_exit(g_failed ? 1 : 0);
}


/* ---------------------------------------------------------------- the fixes of the review of S3 + S4 (phases 3, 4, 5) */
/* Phase 3 is a loader of the store protocol on a new store, with the store's writes made to fail where a disk can fail (store_test_write_fault) and the memory of a pass to run out (db_store_test_bits_fail):
 *   H1  an entry that could not be recorded is not swept as unlisted (and a pass in which one failed keeps no cursor); the same when the bit of a zone could not be set
 *   M5  a CHANGES delete that the store cannot make is not counted as done (the cursor is not kept) and is made again
 *   M6  a body that is dropped because the stamp moved asks for the zone again (a fetch that was in flight when the stamp changed)
 *   M7  a zone of 63 labels or more is found (the depth skip of the lookup), and the depth bound is exact with several threads that put zones and delete them
 *   L8  the records of the secondary and catalog zones are not counted with the zones of the directory twice
 *   L11 the reserve of a pass is bounded by what the store holds, not by what the loader claims
 *   L7  the hold of the mass-delete guard is in the store: the cursor of the view is not valid, so a restart makes a pass
 * Phase 4 (a legacy loader) makes three zones with three settings texts, and phase 5 is the next start with a settings.dat in which the id of one text cannot be taken (L2): the file is not cut, the ids that
 * follow are not reused. */
#define NF 1200                                                         /* zones of the first fill of phase 3 */
static uint32_t g_fx_zid;
static const char *g_fx_op;
static int g_fx_err;
static int fx_fault(const char *op, uint32_t zid) { return (g_fx_op && strcmp(op, g_fx_op) == 0 && zid == g_fx_zid) ? g_fx_err : 0; }
static _Atomic int g_dbs_jw_nospc;                                     /* 0.7: the journal ring's write meets ENOSPC while it is set */
static int dbs_jw_fault(uint64_t pos, uint64_t len) { (void)pos; (void)len; return atomic_load(&g_dbs_jw_nospc) ? ENOSPC : 0; }

static void fx_pass(int fd, kdb_enc_t *e, uint64_t batch, int n, const bool *omit, uint64_t cursor, bool complete) {
    static pz_t page[2048];
    int k = 0;
    uint32_t pg = 0;
    uint64_t total = 0;
    p_manifest_begin(fd, e, batch, (uint64_t)n, cursor, true);
    for (int i = 0; i < n; i++) {
        if (omit && omit[i]) continue;
        p_zone(&page[k], i);
        page[k].stamped = true;
        page[k].gen = g_pserial[i];
        page[k].time = 10 * g_pserial[i];
        k++;
        total++;
        if (k == 2048) {
            p_manifest_page(fd, e, batch, pg++, page, k);
            k = 0;
        }
    }
    if (k) p_manifest_page(fd, e, batch, pg++, page, k);
    p_manifest_end(fd, e, batch, total, 0, cursor, complete);
}

/* the cursor is there and is the configuration's hash only: nothing of the loader's (what a hold of the guard leaves) */
static bool cursor_unset(store_t *st) {
    bool valid = false;
    uint64_t cur = 0;
    uint8_t id[STORE_IDENT_MAX];
    size_t il = 0;
    int vid = store_view_id(st, "default");
    if (vid < 0 || store_get_cursor(st, (uint16_t)vid, &valid, &cur, id, &il) != 0) return false;
    uint64_t c2;
    uint8_t i2[STORE_IDENT_MAX];
    size_t l2 = 0;
    return valid && il == 8 && !db_recon_cursor_get("default", &c2, i2, &l2);
}

/* a name of `labels` labels (the last is "test"), the first one `first`; written to out */
static void fx_deep_name(char *out, size_t cap, int labels, const char *first) {
    size_t o = (size_t)snprintf(out, cap, "%s.", first);
    for (int i = 1; i < labels - 1 && o < cap; i++) o += (size_t)snprintf(out + o, cap - o, "a.");
    if (o < cap) snprintf(out + o, cap - o, "test.");
}

#define FX_THREADS 4
#define FX_EACH 60
static void *fx_put_thread(void *arg) {
    const int k = (int)(intptr_t)arg;
    for (int i = 0; i < FX_EACH; i++) {
        char first[32], name[400];
        snprintf(first, sizeof(first), "w%di%d", k, i);
        const int labels = 3 + (i * 7 + k * 11) % 70;                    /* 3..72 labels: the zones of 63 and more among them */
        fx_deep_name(name, sizeof(name), labels, first);
        db_recon_entry_t re;
        memset(&re, 0, sizeof(re));
        re.source_id = 500000 + k * 1000 + i;
        re.name = name;
        re.kind = KDB_ZK_PRIMARY;
        re.stamped = true;
        re.gen = 1;
        re.time = 1;
        uint32_t zid;
        (void)db_recon_change("default", &re, &zid);
        if (i % 3 == 2) (void)db_recon_delete("default", re.source_id - 1, NULL);             /* (the refresh of the bound runs in between) */
    }
    return NULL;
}

typedef struct { char name[64]; uint64_t id; int64_t sid; } rq_t;
/* the FETCH_REQs that come within `ms` of silence */
/* The requests that the ingest thread makes of the loader, until it is quiet.  The first one is waited for `ms` (it may take a batch, a tick); once one has come the others follow within a few
 * milliseconds, so the quiet that ends the collection is a fifth of that (at least 300 ms) and not `ms` again: with the full time after every request the cases of this test spent 26 s of a
 * minute doing nothing.  KARIDNS_STORE_LONG=1 keeps the full time. */
static int rq_collect(ch_t *fc, rq_t *out, int max, int ms) {
    int n = 0;
    kdb_msg_t m;
    const char *lg = getenv("KARIDNS_STORE_LONG");
    const int quiet = lg && lg[0] == '1' ? ms : (ms / 5 < 300 ? 300 : ms / 5);
    int wait = ms;
    while (ch_next(fc, &m, wait)) {
        if (m.type == KDB_T_FETCH_REQ) wait = quiet;
        if (m.type != KDB_T_FETCH_REQ || n >= max) continue;
        snprintf(out[n].name, sizeof(out[n].name), "%s", m.u.fetch_req.name);
        out[n].id = m.u.fetch_req.request_id;
        out[n].sid = m.u.fetch_req.source_id;
        n++;
    }
    return n;
}
/* the requests when at least one is expected: up to first_ms for the first one (it can come after a batch's commit, behind a slow fsync: CI flakes row 91), then
 * the usual quiet window, so that a passing run is not slower */
static int rq_collect_q(ch_t *fc, rq_t *out, int max, int first_ms, int quiet_ms) {
    int n = 0;
    kdb_msg_t m;
    int wait = first_ms;
    while (ch_next(fc, &m, wait)) {
        if (m.type == KDB_T_FETCH_REQ) wait = quiet_ms;
        if (m.type != KDB_T_FETCH_REQ || n >= max) continue;
        snprintf(out[n].name, sizeof(out[n].name), "%s", m.u.fetch_req.name);
        out[n].id = m.u.fetch_req.request_id;
        out[n].sid = m.u.fetch_req.source_id;
        n++;
    }
    return n;
}

static bool wait_rec(store_t *st, const char *name, uint8_t state, uint32_t serial, uint64_t gen, bool stale, int ms);
static int run_fixes(const char *dir) {
    printf("[the store protocol: the fixes of the review of S3 + S4 (phase 3)]\n");
    char sdir[600];
    snprintf(sdir, sizeof(sdir), "%s/s", dir);
    static server_config_t cfg;
    char conf[2048];
    snprintf(conf, sizeof(conf),
             "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; store \"%s\"; store-mode map; "
             "store-threads 2; }; };\n"
             "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n", sdir);
    CHECK(parse_named_conf(conf, &cfg) == 0);
    atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
    rebuild_zone_db_from_config(&cfg, false);
    char msg[400];
    CHECK(db_store_frontend_open(&cfg.database, false, (uid_t)-1, (gid_t)-1, msg, sizeof(msg)) && db_store_dir_fd() >= 0);
    CHECK(db_store_start(&cfg) && db_store_enabled());
    store_t *st = db_store_handle();
    CHECK(st != NULL);
    int a[2], f[2], cs[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, a) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, f) == 0 && socketpair(AF_UNIX, SOCK_SEQPACKET, 0, cs) == 0);
    int ends[3] = { a[1], f[1], cs[1] };
    for (int i = 0; i < 3; i++) fcntl(ends[i], F_SETFL, fcntl(ends[i], F_GETFL, 0) | O_NONBLOCK);
    park_register_worker(0, -1);
    CHECK(db_ingest_start(a[1], cs[1], f[1]));
    static ch_t mainc, fetchc;
    ch_init(&mainc, a[0], KDB_FROM_BACKEND);
    ch_init_fetch(&fetchc, f[0], KDB_FROM_BACKEND);
    kdb_enc_t e;
    kdb_enc_init(&e);
    kdb_msg_t m;
    memset(&g_wctx, 0, sizeof(g_wctx));
    g_query_bg_fetch = no_bg_fetch;
    g_query_bg_attach = no_bg_fetch;
    for (int i = 0; i < PN + 16; i++) g_pserial[i] = 1;
    kdb_enc_begin(&e, KDB_T_HELLO);
    kdb_enc_u16(&e, 1, KDB_VERSION); kdb_enc_str(&e, 2, "test-loader"); kdb_enc_str(&e, 3, "sqlite3"); kdb_enc_u32(&e, 4, 4242); kdb_enc_u32(&e, 5, KDB_FEAT_STORE | KDB_FEAT_BATCH_STATUS | KDB_FEAT_IMAGE); kdb_enc_u32(&e, 6, ZONE_IMAGE_VERSION);
    kdb_enc_end(&e);
    ch_send(a[0], &e);
    CHECK(ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_CONFIG && m.u.config.store_proto);
    CHECK(ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_DEBUG);
    const int vid = store_view_id(st, "default");
    CHECK(vid >= 0);
    static bool omit[PN + 16];
    memset(omit, 0, sizeof(omit));
    store_zone_t z;
    store_test_write_fault = fx_fault;

    /* -- a first fill */
    p_batch_begin(a[0], &e, 1, KDB_BATCH_STARTUP, 0);
    fx_pass(a[0], &e, 1, NF, NULL, 100, true);
    p_batch_end(a[0], &e, 1, NF, 0);
    CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS) && m.u.batch_result.n_applied == NF);
    (void)serve_stored(&fetchc, f[0], &e, st, NF, 300);
    CHECK(wait_stored(st, NF, 30000));
    CHECK(cursor_is(st, 100));
    {                                                       /* 0.7: the first fill of the empty store was unlogged (store_bulk_begin() in db_recon_begin()); the ticker ends it once its bodies are in */
        for (int w = 0; w < 10000 && store_bulk(st) != 0; w++) usleep(1000);
        store_stats_t ss;
        store_stats(st, &ss);
        CHECK_MSG(ss.bulk_fills == 1 && ss.bulk_unlogged_records >= (uint64_t)NF && ss.bulk_active == 0 && ss.bulk_ended_unix > 0 && ss.journal_boost == 0,
                  "bulk: fills %llu, unlogged %llu, active %u, ended %llu, boost %llu", (unsigned long long)ss.bulk_fills, (unsigned long long)ss.bulk_unlogged_records, ss.bulk_active,
                  (unsigned long long)ss.bulk_ended_unix, (unsigned long long)ss.journal_boost);
    }

    /* -- 0.7 M3: the bodies of a first fill, which nobody waits for, are stored as the images they are: no entry is made, the registry does not change, and the counters say so.  The first query
     *    (db_store_attach_zone(): what a worker does) attaches the zone from its record. */
    {
        store_fill_t sf;
        CHECK(db_ingest_fill_stats(&sf));
        CHECK_MSG(sf.images >= (uint64_t)NF && sf.store_only >= (uint64_t)NF && sf.resident == 0 && sf.invalid == 0 && sf.image_bytes >= (uint64_t)NF * sizeof(zone_image_t) && sf.validate_ns > 0,
                  "store.fill: images %llu, store_only %llu, resident %llu, invalid %llu, bytes %llu", (unsigned long long)sf.images, (unsigned long long)sf.store_only, (unsigned long long)sf.resident,
                  (unsigned long long)sf.invalid, (unsigned long long)sf.image_bytes);
        CHECK(!in_memory("m0007.test.") && dbreg_lookup_entry("default", "m0007.test.") == NULL);
        db_store_attach_zone("default", "m0007.test.");
        for (int i = 0; i < 500 && !in_memory("m0007.test."); i++) usleep(10000);
        CHECK(in_memory("m0007.test.") && dbreg_lookup_entry("default", "m0007.test.") != NULL);
    }

    /* -- H1: a zone whose new stamp could not be recorded (the disk is full) is listed by the database: it is not swept, with the zone the database no longer lists in the same pass, and the pass keeps no
     *    cursor.  (Before: the entry did not set the bit of its zone, and the sweep deleted it.) */
    g_pserial[3] = 2;
    CHECK(zrec(st, "m0003.test", &z));
    g_fx_zid = z.zid;
    g_fx_op = "set_stamp";
    g_fx_err = -ENOSPC;
    omit[1100] = true;
    p_batch_begin(a[0], &e, 2, KDB_BATCH_AUTO, 0);
    fx_pass(a[0], &e, 2, NF, omit, 200, true);
    p_batch_end(a[0], &e, 2, NF - 1, 0);
    CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS) && m.u.batch_result.n_rejected == 1 && m.u.batch_result.n_deleted == 0);
    CHECK(zrec(st, "m0003.test", &z) && z.state == STORE_STATE_STORED && z.stamp_gen == 1 && z.serial == 1);       /* (kept as it was) */
    CHECK(zrec(st, "m1100.test", &z));                                  /* (the database does not list it, and nothing was swept) */
    CHECK(zones_now(st) == NF && cursor_is(st, 100));
    g_fx_op = NULL;
    p_batch_begin(a[0], &e, 3, KDB_BATCH_AUTO, 0);                     /* (the next pass: the disk has room) */
    fx_pass(a[0], &e, 3, NF, omit, 300, true);
    p_batch_end(a[0], &e, 3, NF - 1, 0);
    CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS) && m.u.batch_result.n_rejected == 0);
    (void)serve_stored(&fetchc, f[0], &e, st, NF - 1, 1000);
    CHECK(wait_stored(st, NF - 1, 30000));
    CHECK(!zrec(st, "m1100.test", &z) && zrec(st, "m0003.test", &z) && z.serial == 2 && z.stamp_gen == 2 && cursor_is(st, 300));

    /* -- 0.7: the store cannot make a batch durable (its journal meets ENOSPC at the batch end): BATCH_RESULT says so in tag 7 (this loader has KDB_FEAT_BATCH_STATUS), the counter
     *    and the status show it; once the journal is written again the next batch is answered as recorded */
    {
      db_recon_status_t rs0, rs1;
      db_recon_status(&rs0);
      atomic_store(&g_dbs_jw_nospc, 1);                                 /* (before the pass: set after it, the tick's group commit could make every record of the pass durable first, and the */
      store_test_jw_fault = dbs_jw_fault;                               /*  batch end, with nothing left to commit, answered 0: CI 2026-11-27, coverage 3/4) */
      p_batch_begin(a[0], &e, 40, KDB_BATCH_AUTO, 0);
      fx_pass(a[0], &e, 40, NF, omit, 350, true);
      p_batch_end(a[0], &e, 40, NF - 1, 0);
      CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS) && m.u.batch_result.batch_id == 40 && m.u.batch_result.store_error == ENOSPC);
      db_recon_status(&rs1);
      CHECK(rs1.batch_store_errors == rs0.batch_store_errors + 1 && rs1.batch_store_last == -ENOSPC);
      atomic_store(&g_dbs_jw_nospc, 0);                                 /* the room comes back: the flusher writes the journal again */
      store_stats_t ss;
      for (int w = 0; w < 5000; w++) { store_stats(st, &ss); if (ss.journal_state == STORE_JOURNAL_OK) break; usleep(1000); }
      CHECK(ss.journal_state == STORE_JOURNAL_OK);
      store_test_jw_fault = NULL;
      p_batch_begin(a[0], &e, 41, KDB_BATCH_AUTO, 0);
      fx_pass(a[0], &e, 41, NF, omit, 360, true);
      p_batch_end(a[0], &e, 41, NF - 1, 0);
      CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS) && m.u.batch_result.batch_id == 41 && m.u.batch_result.store_error == 0);
      CHECK(cursor_is(st, 360));
    }

    /* -- H1: the bit of a zone that the pass lists cannot be set (no memory): the same, nothing is swept */
    omit[1101] = true;
    db_store_test_bits_fail = 4;
    p_batch_begin(a[0], &e, 4, KDB_BATCH_AUTO, 0);
    fx_pass(a[0], &e, 4, NF, omit, 400, true);
    p_batch_end(a[0], &e, 4, NF - 2, 0);
    CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS) && m.u.batch_result.n_deleted == 0);
    CHECK(zrec(st, "m1101.test", &z) && zones_now(st) == NF - 1 && cursor_is(st, 360));
    db_store_test_bits_fail = 0;
    p_batch_begin(a[0], &e, 5, KDB_BATCH_AUTO, 0);
    fx_pass(a[0], &e, 5, NF, omit, 500, true);
    p_batch_end(a[0], &e, 5, NF - 2, 0);
    CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS) && m.u.batch_result.n_deleted == 1);
    CHECK(!zrec(st, "m1101.test", &z) && cursor_is(st, 500));

    /* -- M5: the store cannot delete a zone the change log deletes: not counted as done, the zone stays, the cursor is not kept; the same delete later works.  (Before: counted, the cursor saved, the record
     *    survived and came back after a restart.) */
    CHECK(zrec(st, "m0005.test", &z));
    g_fx_zid = z.zid;
    g_fx_op = "delete";
    g_fx_err = -EIO;
    {
        pc_t c[1];
        memset(c, 0, sizeof(c));
        c[0] = (pc_t){ .sid = p_sid(5), .op = KDB_CH_DELETE, .has_name = true };
        pn_name(c[0].name, sizeof(c[0].name), 5);
        p_batch_begin(a[0], &e, 6, KDB_BATCH_AUTO, 0);
        p_changes(a[0], &e, 6, 600, true, c, 1);
        p_batch_end(a[0], &e, 6, 0, 1);
        CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS) && m.u.batch_result.n_deleted == 0 && m.u.batch_result.n_rejected == 1);
        CHECK(zrec(st, "m0005.test", &z) && cursor_is(st, 500));
        g_fx_op = NULL;
        p_batch_begin(a[0], &e, 7, KDB_BATCH_AUTO, 0);
        p_changes(a[0], &e, 7, 610, true, c, 1);
        p_batch_end(a[0], &e, 7, 0, 1);
        CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS) && m.u.batch_result.n_deleted == 1);
        CHECK(!zrec(st, "m0005.test", &z) && cursor_is(st, 610));
    }

    /* -- M6: a fetch of a zone is in flight when the database changes the zone again; the body that arrives is for the old stamp and is dropped, and the zone is asked for again.  (Before: nothing asked
     *    again, the record stayed wanted for ever.) */
    {
        pc_t c[1];
        memset(c, 0, sizeof(c));
        c[0] = (pc_t){ .sid = p_sid(1300), .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = 1, .time = 10 };
        pn_name(c[0].name, sizeof(c[0].name), 1300);
        g_pserial[1300] = 1;
        p_batch_begin(a[0], &e, 8, KDB_BATCH_AUTO, 0);
        p_changes(a[0], &e, 8, 620, true, c, 1);
        p_batch_end(a[0], &e, 8, 1, 0);
        CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS));
        CHECK(ch_next(&fetchc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, "m1300.test.") == 0);
        const uint64_t rid = m.u.fetch_req.request_id;
        c[0].gen = 2;
        c[0].time = 20;
        p_batch_begin(a[0], &e, 9, KDB_BATCH_AUTO, 0);
        p_changes(a[0], &e, 9, 630, true, c, 1);
        p_batch_end(a[0], &e, 9, 1, 0);
        CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS));
        send_zone(f[0], &e, "m1300.test.", 1, rid, p_sid(1300));         /* (the body of the first stamp) */
        CHECK(ch_next(&fetchc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, "m1300.test.") == 0);
        send_zone(f[0], &e, "m1300.test.", 2, m.u.fetch_req.request_id, p_sid(1300));
        CHECK(wait_stored(st, NF - 2, 30000));
        CHECK(zrec(st, "m1300.test", &z) && z.state == STORE_STATE_STORED && z.serial == 2 && z.stamp_gen == 2 && !(z.flags & STORE_F_STALE));
    }

    /* -- L8: the record of a secondary zone is the memory of a zone of the heap directory: not a zone of the directory's total */
    {
        pc_t c[1];
        memset(c, 0, sizeof(c));
        c[0] = (pc_t){ .sid = 9001, .op = KDB_CH_UPSERT, .has_name = true, .kind = KDB_ZK_SECONDARY, .stamped = true, .gen = 1, .time = 5 };
        snprintf(c[0].name, sizeof(c[0].name), "sec1.test.");
        p_batch_begin(a[0], &e, 10, KDB_BATCH_AUTO, 0);
        p_changes(a[0], &e, 10, 640, true, c, 1);
        p_batch_end(a[0], &e, 10, 1, 0);
        CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS));
        (void)serve_want(&fetchc, f[0], &e, 1, 800, -1, -1);
        store_stats_t ss;
        store_stats(st, &ss);
        CHECK(ss.zones_nonstore == 1 && ss.zones_known + ss.zones_stored == (uint64_t)NF - 2 + 1);
        CHECK(dbdir()->counters(0) == (uint64_t)NF - 2);             /* (the secondary's record is not in it) */
    }

    /* -- M7: a zone of 63 labels and more is found; the bound is exact when threads put and delete zones */
    {
        pc_t c[1];
        memset(c, 0, sizeof(c));
        c[0] = (pc_t){ .sid = 700001, .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = 1, .time = 10 };
        fx_deep_name(c[0].name, sizeof(c[0].name), 70, "deep");
        char deepcopy[400];
        snprintf(deepcopy, sizeof(deepcopy), "%s", c[0].name);
        p_batch_begin(a[0], &e, 11, KDB_BATCH_AUTO, 0);
        p_changes(a[0], &e, 11, 650, true, c, 1);
        p_batch_end(a[0], &e, 11, 1, 0);
        CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS));
        CHECK(dbdir()->depth_max(vid) == 63);
        zref_t zr;
        CHECK(zref_of(deepcopy, &zr) && zr.zid != ZREF_NOZID);             /* (before: the depth skip hid it until a restart) */
        (void)serve_want(&fetchc, f[0], &e, 1, 800, -1, -1);
        pthread_t th[FX_THREADS];
        for (int k = 0; k < FX_THREADS; k++) CHECK(pthread_create(&th[k], NULL, fx_put_thread, (void *)(intptr_t)k) == 0);
        for (int k = 0; k < FX_THREADS; k++) pthread_join(th[k], NULL);
        CHECK(dbdir()->depth_max(vid) == store_view_depth_max(st, (uint16_t)vid));
        CHECK(dbdir()->depth_max(vid) == 63);
        (void)serve_fetches(&fetchc, f[0], &e, 1500, -1, -1);
    }

    /* -- L11: the loader's estimate is a claim.  A first fill reserves what the loader announces (round 10: the whole estimate, so that a fill of 10M zones grows the index no more than once), up to what
     *    memory-limit can give the two indexes (a quarter of it at 43 bytes a zone) and the address space of the tables; a loader that claims four million zones with a limit that holds 1.5 million
     *    makes the store reserve about that, not four million records */
    {
        char why[200];
        store_stats_t s1;
        /* (the limit is the configuration's memory-limit: the cache thread of dns_db_ingest.c writes that back every 50 ms, and a limit set only with dbreg_cache_set_limit() was sometimes undone
         *  before db_recon_begin() read it, which then reserved the whole 4M: CI flakes row 65) */
        static server_config_t cfgm;
        const uint64_t lim11 = 1500000ull * 43 * 4;
        cfgm = cfg;
        cfgm.database.memory_limit = lim11;
        cfgm.database.memory_limit_unlimited = false;
        atomic_store_explicit(&g_config_db.active, &cfgm, memory_order_release);
        for (int i = 0; i < 300 && dbreg_cache_limit() != lim11; i++) usleep(10000);
        CHECK(dbreg_cache_limit() == lim11);
        CHECK(db_recon_begin("default", 4000000, false, why, sizeof(why)));
        store_stats(st, &s1);
        CHECK(s1.zt_capacity >= 1400000 && s1.zt_capacity < 3000000);
        CHECK(s1.ix_slots >= 1400000 * 8 / 3 && s1.ix_slots < 3000000 * 8 / 3);
        CHECK(s1.journal_boost == 1 && s1.journal_boosts >= 1);          /* (round 12: a pass that reserved is a bulk fill: the journal may grow to a larger size) */
        const uint64_t boosts = s1.journal_boosts;
        db_recon_abort();
        store_stats(st, &s1);
        CHECK(s1.journal_boost == 0 && s1.journal_boosts == boosts);     /* (a pass that was cut off ends it) */
        db_recon_abort();                                                /* (nothing is active now: no effect) */
        CHECK(dbreg_cache_limit() == lim11);
        CHECK(db_recon_begin("default", 4000000, false, why, sizeof(why)));
        store_stats(st, &s1);
        CHECK(s1.journal_boost == 1 && s1.journal_boosts == boosts + 1);
        CHECK(db_recon_begin("default", 0, false, why, sizeof(why)));    /* (the next pass drops it: no reserve is needed, the flag is cleared) */
        store_stats(st, &s1);
        CHECK(s1.journal_boost == 0);
        db_recon_abort();
        CHECK(db_recon_begin("default", 4000000, false, why, sizeof(why)));
        store_stats(st, &s1);
        CHECK(s1.journal_boost == 1);
        db_recon_end_t oe;
        db_recon_end(false, 0, false, 0, NULL, 0, &oe);                  /* (the end of the entries: the loader did not finish the list, nothing is swept; the flag goes first) */
        store_stats(st, &s1);
        CHECK(s1.journal_boost == 0);
        atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
        for (int i = 0; i < 300 && dbreg_cache_limit() == lim11; i++) usleep(10000);
        CHECK(dbreg_cache_limit() != lim11);
    }

    /* -- L7: the guard holds a pass that lists 100 of the zones; the hold is in the store (the cursor of the view is not valid), and nothing is deleted.  (Before: the old cursor stayed, and a restart read
     *    only the changes after it and never made the pass that finds the same again.) */
    {
        const uint64_t before = zones_now(st);
        memset(omit, 0, sizeof(omit));
        for (int i = 100; i < NF; i++) omit[i] = true;
        omit[5] = true;                                                  /* (deleted above) */
        p_batch_begin(a[0], &e, 12, KDB_BATCH_FULL, 0);
        fx_pass(a[0], &e, 12, NF, omit, 700, true);
        p_batch_end(a[0], &e, 12, 99, 0);
        CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS) && m.u.batch_result.n_deleted == 0);
        CHECK(zones_now(st) == before);
        db_recon_status_t rs;
        db_recon_status(&rs);
        CHECK(rs.guard_views == 1);
        CHECK(cursor_unset(st));
    }
    /* -- L13 (review of M3): the limits of the configuration on the store-only path.  The bodies of the first fill, which nobody waits for, go to the store as images; max-records, max-records-per-type,
     *    max-types-per-name and max-zone-ttl must refuse them there as they refuse a zone that is installed (dns_db_ingest.c job_execute(): zone_limits_gate_settings()).  Five new zones are listed; the
     *    loader sends a zone within the limits and four that break one limit each, and only the first is stored (the others stay known, without an image) */
    {
        static server_config_t cfgl;
        char confl[2048];
        snprintf(confl, sizeof(confl),
                 "options { max-records 8; max-records-per-type 3; max-types-per-name 4; max-zone-ttl 600; database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; store \"%s\"; store-mode map; "
                 "store-threads 2; }; };\n"
                 "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n", sdir);
        CHECK(parse_named_conf(confl, &cfgl) == 0);
        atomic_store_explicit(&g_config_db.active, &cfgl, memory_order_release);
        memset(omit, 0, sizeof(omit));
        p_batch_begin(a[0], &e, 13, KDB_BATCH_AUTO, 0);
        fx_pass(a[0], &e, 13, NF + 100 + 5, omit, 9000, false);                  /* (zones 1300..1304 are new; the others are unchanged or known already) */
        p_batch_end(a[0], &e, 13, NF + 100 + 5, 0);
        CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS));
        static const char *const HD = "@ SOA ns1 host 1 3600 600 86400 300\n@ NS ns1\n";
        const char *const body[5] = {
            "www A 192.0.2.1\n",                                                                                      /* 3 records: within every limit */
            "a1 A 192.0.2.1\na2 A 192.0.2.2\na3 A 192.0.2.3\na4 A 192.0.2.4\na5 A 192.0.2.5\na6 A 192.0.2.6\na7 A 192.0.2.7\n",   /* 9 records: above max-records 8 */
            "x A 192.0.2.1\nx A 192.0.2.2\nx A 192.0.2.3\nx A 192.0.2.4\n",                                           /* 4 A RRs at one name: above max-records-per-type 3 */
            "t A 192.0.2.1\nt AAAA 2001:db8::1\nt TXT \"a\"\nt MX 10 ns1\nt HINFO \"a\" \"b\"\n",                      /* 5 types at one name: above max-types-per-name 4 */
            "www A 192.0.2.1\n",                                                                                      /* ($TTL 700 below: above max-zone-ttl 600) */
        };
        rq_t rq[200];
        const int nrq = rq_collect(&fetchc, rq, 200, 3000);
        CHECK(nrq >= 5);
        for (int i = 0; i < nrq; i++) {
            const int idx = pn_index(rq[i].name);
            if (idx >= NF + 100 && idx < NF + 105) {
                char apex[40], text[2000];
                snprintf(apex, sizeof(apex), "%s", rq[i].name);
                snprintf(text, sizeof(text), "$ORIGIN %s\n$TTL %d\n%s%s", apex, idx == NF + 104 ? 700 : 300, HD, body[idx - NF - 100]);
                zone_image_t *img = zi_from_text(apex, text);
                CHECK(img != NULL);
                if (!img) continue;
                zi_zone_msgs(&e, 0, apex, rq[i].sid, 1, img, rq[i].id, NULL, NULL, 0, 1);
                zone_image_free(img);
                ch_send(f[0], &e);
            } else {
                send_zone(f[0], &e, rq[i].name, g_pserial[idx >= 0 && idx < PN + 16 ? idx : 0] ? g_pserial[idx >= 0 && idx < PN + 16 ? idx : 0] : 1, rq[i].id, rq[i].sid);
            }
        }
        CHECK(wait_rec(st, "m1300.test", STORE_STATE_STORED, 1, 1, false, 5000));                                  /* (within the limits: stored) */
        usleep(500000);
        for (int k = 1; k < 5; k++) {
            char nm[40];
            snprintf(nm, sizeof(nm), "m%04d.test", NF + 100 + k);
            CHECK_MSG(zrec(st, nm, &z) && z.state == STORE_STATE_KNOWN, "%s is over a limit: its body was not stored (state %d)", nm, zrec(st, nm, &z) ? (int)z.state : -1);
        }
        /* a limit that was tightened after the image was stored: the attach checks the image against the limits as they are now (before: it attached unchecked, a zone over max-records served for ever).  The zone is set back
         * to known, to be read from the database again, where its body is refused with the reason */
        {
            static server_config_t cfgt;
            char conft[2048];
            snprintf(conft, sizeof(conft),
                     "options { max-records 2; database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; store \"%s\"; store-mode map; "
                     "store-threads 2; }; };\n"
                     "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n", sdir);
            CHECK(parse_named_conf(conft, &cfgt) == 0);
            atomic_store_explicit(&g_config_db.active, &cfgt, memory_order_release);
            char att[40] = "";                                                                                 /* (a zone of the first fill that is only in the store: its body went there as an image, no entry was made) */
            for (int i = 100; i < 400 && !att[0]; i++) {
                char cand[40];
                snprintf(cand, sizeof(cand), "m%04d.test.", i);
                if (stored_only(cand)) snprintf(att, sizeof(att), "%s", cand);
            }
            CHECK(att[0] != '\0');
            db_store_attach_zone("default", att);
            usleep(700000);
            { char nm_[40]; snprintf(nm_, sizeof(nm_), "%.*s", (int)strlen(att) - 1, att); CHECK_MSG(!in_memory(att) && zrec(st, nm_, &z) && z.state == STORE_STATE_KNOWN, "%s is over the tightened limit: not attached, set back to known", att); }
            (void)rq_collect(&fetchc, rq, 200, 500);                                       /* (the zone is asked for again: nobody answers here) */
        }
        atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
        (void)serve_fetches(&fetchc, f[0], &e, 300, -1, -1);
    }

    store_test_write_fault = NULL;
    db_store_batch_end();
    printf("%d checks, %d failed\n", g_checks, g_failed);
    fflush(stdout);
    test_exit(g_failed ? 1 : 0);
}

/* ---------------------------------------------------------------- phase 6: a fetched body is installed only for the stamp it was asked for */
/* ingest-threads 2.  The check "the record still has the stamp the request was made for" (job_execute()) is made before the install, which takes a long time; the ingest thread (a CHANGES or manifest
 * entry, a delete) does not wait for the builders.  The version that dbreg_commit() puts in the store gets the record's stamp, so before the fix an older body was installed under the newer stamp (the record
 * said "current" and nothing fetched the zone again), and a zone that was deleted in between was written back.  The test hook of db_store_commit_begin() runs the other writer in the window, in a thread of its
 * own, while two builders have a body each in hand: the newer stamp always wins, a zone that was deleted stays deleted, a body that was dropped is asked for again, and a writer that comes while the commit holds
 * the step waits for it.  The same for a zone the store cannot name (the root zone: a zone of the heap directory). */
enum { HK_UPSERT = 1, HK_DELETE, HK_INNER, HK_FAULT, HK_HOLD };
typedef struct {
    const char *zone;                   /* with the trailing dot */
    int act;
    int64_t sid;
    uint64_t gen, time;                 /* the stamp the other writer records */
    _Atomic bool used, mover_done, started, blocked_seen;
    pthread_t th;
} hk_t;
#define HK_MAX 16
static hk_t g_hk[HK_MAX];
static int g_hk_n;
static _Atomic int g_hk_arrived, g_hk_expect;
static _Atomic bool g_hk_timeout;

static void *hk_mover(void *arg) {
    hk_t *h = arg;
    if (h->act == HK_DELETE) {
        (void)db_recon_delete("default", h->sid, h->zone);
    } else {
        db_recon_entry_t re;
        memset(&re, 0, sizeof(re));
        re.source_id = h->sid;
        re.name = h->zone;
        re.kind = KDB_ZK_PRIMARY;
        re.stamped = true;
        re.gen = h->gen;
        re.time = h->time;
        uint32_t zid;
        (void)db_recon_change("default", &re, &zid);
    }
    atomic_store(&h->mover_done, true);
    return NULL;
}

static void hk_start(hk_t *h) {
    if (pthread_create(&h->th, NULL, hk_mover, h) == 0) atomic_store(&h->started, true);
}

static pthread_mutex_t g_hk_mu = PTHREAD_MUTEX_INITIALIZER;        /* (the table is set by the test thread and read by the builders: the socket between them is no synchronization TSan knows) */
/* (where 0 runs after the builder staged the image of the commit (store_put_stage(), CI flake row 53): the builder holds ap_mu, the lock of the writers of images, and io_hold here, so what this hook runs
 * must not wait for either.  HK_HOLD: a thread takes the records lock and keeps it until the test has seen the fallback, the staged commit finds it taken for more than REC_STAGE_WAIT_MS and gives its stage up) */
static void race_hook(int where, const char *zone) {
    hk_t *h = NULL;
    pthread_mutex_lock(&g_hk_mu);
    for (int i = 0; i < g_hk_n && !h; i++)
        if (g_hk[i].zone && strcmp(g_hk[i].zone, zone) == 0 && !atomic_load(&g_hk[i].used)) {
            h = &g_hk[i];
            if (h->act != HK_INNER || where == 1) atomic_store(&h->used, true);          /* (this call takes the case; an inner one is taken inside the step) */
        }
    pthread_mutex_unlock(&g_hk_mu);
    if (!h) return;
    if (h->act == HK_FAULT) {                                            /* (S5 leftover c: the record of the zone cannot be read when the builder takes the step: a damaged cell) */
        if (where == 0) {
            atomic_store(&db_store_test_rec_fault_zone, h->zone);
            atomic_store(&h->mover_done, true);
        }
        return;
    }
    if (h->act == HK_HOLD) {
        if (where == 0) {
            db_store_test_rec_hold_start();
            atomic_store(&h->mover_done, true);
        }
        return;
    }
    if (where == 0) {
        atomic_fetch_add(&g_hk_arrived, 1);                              /* (the writer is inside the window before it goes on) */
        for (int t = 0; t < 1000 && atomic_load(&g_hk_arrived) < atomic_load(&g_hk_expect); t++) usleep(10000);
        if (atomic_load(&g_hk_arrived) < atomic_load(&g_hk_expect)) atomic_store(&g_hk_timeout, true);
        if (h->act == HK_INNER) return;
        hk_start(h);                                                      /* (the other writer runs to its end before this builder goes on) */
        if (atomic_load(&h->started)) pthread_join(h->th, NULL);
    } else if (h->act == HK_INNER) {
        hk_start(h);                                                      /* (inside the step: the other writer has to wait for it) */
        usleep(250000);
        atomic_store(&h->blocked_seen, !atomic_load(&h->mover_done));
    }
}

static void hk_set(int n, int act, const char *zone, int64_t sid, uint64_t gen, uint64_t time) {
    pthread_mutex_lock(&g_hk_mu);
    hk_t *h = &g_hk[n];
    h->zone = zone;
    h->act = act;
    h->sid = sid;
    h->gen = gen;
    h->time = time;
    atomic_store(&h->used, false);
    atomic_store(&h->mover_done, false);
    atomic_store(&h->started, false);
    atomic_store(&h->blocked_seen, false);
    if (n + 1 > g_hk_n) g_hk_n = n + 1;
    pthread_mutex_unlock(&g_hk_mu);
}

static const rq_t *rq_find(const rq_t *r, int n, const char *name) {
    for (int i = 0; i < n; i++)
        if (strcmp(r[i].name, name) == 0) return &r[i];
    return NULL;
}

static void send_root_zone(int fd, kdb_enc_t *e, uint32_t serial, uint64_t req, int64_t sid) {
    zone_image_t *img = zi_zone(".", serial, NULL, NULL, 0);
    zi_zone_msgs(e, 0, ".", sid, serial, img, req, NULL, NULL, 0, (int)serial);
    zone_image_free(img);
    ch_send(fd, e);
}

static bool wait_rec(store_t *st, const char *name, uint8_t state, uint32_t serial, uint64_t gen, bool stale, int ms) {
    store_zone_t z;
    for (int t = 0; t < ms / 10; t++) {
        if (zrec(st, name, &z) && z.state == state && z.serial == serial && z.stamp_gen == gen && ((z.flags & STORE_F_STALE) != 0) == stale) return true;
        usleep(10000);
    }
    return false;
}

/* the record is written before the zone is registered (the put, then dbreg_commit()): a zone that is stored is in memory a moment later */
static bool wait_mem(const char *zone, int ms) {
    for (int t = 0; t < ms / 10; t++) {
        if (in_memory(zone)) return true;
        usleep(10000);
    }
    return false;
}

/* 0.7 M3: a body that nobody waits for goes to the store as it is, and the zone is in memory when the first query asks for it (what a worker does) */
static bool attach_mem(const char *zone, int ms) {
    db_store_attach_zone("default", zone);
    return wait_mem(zone, ms);
}

/* 0.7 (CI flake row 53): the image of a commit is written before the records lock, not inside it.  On UFS under parallel I/O that write waited 25 to 647 ms inside the lock (every slow hold of it was the
 * pwritev(), CPU time under 0.1 ms).  The hook of the store runs after every write of an image ahead of the writers' mutex; the builders' commits (db_store_commit_stage_*(), then _begin()) must not be
 * inside the records lock then.  Before the fix every one of them was. */
static _Atomic int g_pw_total, g_pw_in_lock;
static void pw_lock_hook(store_t *s) {
    (void)s;
    atomic_fetch_add(&g_pw_total, 1);
    if (db_store_rec_held()) atomic_fetch_add(&g_pw_in_lock, 1);
}

static int run_stamp_race(const char *dir) {
    printf("[the store protocol: a fetched body is installed only for the stamp it was asked for (phase 6)]\n");
    atomic_store(&db_store_test_no_early_bulk, true);       /* (0.7 first-fill latency: the journal faults below need a logged store) */
    char sdir[600];
    snprintf(sdir, sizeof(sdir), "%s/s", dir);
    static server_config_t cfg;
    char conf[2048];
    snprintf(conf, sizeof(conf),
             "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; store \"%s\"; store-mode map; "
             "store-threads 2; ingest-threads 2; }; };\n"
             "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n", sdir);
    CHECK(parse_named_conf(conf, &cfg) == 0);
    atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
    rebuild_zone_db_from_config(&cfg, false);
    char msg[400];
    CHECK(db_store_frontend_open(&cfg.database, false, (uid_t)-1, (gid_t)-1, msg, sizeof(msg)) && db_store_dir_fd() >= 0);
    CHECK(db_store_start(&cfg) && db_store_enabled());
    store_t *st = db_store_handle();
    CHECK(st != NULL);
    int a[2], f[2], cs[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, a) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, f) == 0 && socketpair(AF_UNIX, SOCK_SEQPACKET, 0, cs) == 0);
    int ends[3] = { a[1], f[1], cs[1] };
    for (int i = 0; i < 3; i++) fcntl(ends[i], F_SETFL, fcntl(ends[i], F_GETFL, 0) | O_NONBLOCK);
    atomic_store(&store_test_prewrite_hook, pw_lock_hook);
    park_register_worker(0, -1);
    db_store_test_commit_hook = race_hook;                              /* (before the builders exist: the hook does nothing for a zone that has no case) */
    CHECK(db_ingest_start(a[1], cs[1], f[1]));
    static ch_t mainc, fetchc;
    ch_init(&mainc, a[0], KDB_FROM_BACKEND);
    ch_init_fetch(&fetchc, f[0], KDB_FROM_BACKEND);
    kdb_enc_t e;
    kdb_enc_init(&e);
    kdb_msg_t m;
    memset(&g_wctx, 0, sizeof(g_wctx));
    g_query_bg_fetch = no_bg_fetch;
    g_query_bg_attach = no_bg_fetch;
    kdb_enc_begin(&e, KDB_T_HELLO);
    kdb_enc_u16(&e, 1, KDB_VERSION); kdb_enc_str(&e, 2, "test-loader"); kdb_enc_str(&e, 3, "sqlite3"); kdb_enc_u32(&e, 4, 4242); kdb_enc_u32(&e, 5, (KDB_FEAT_STORE) | KDB_FEAT_IMAGE); kdb_enc_u32(&e, 6, ZONE_IMAGE_VERSION);
    kdb_enc_end(&e);
    ch_send(a[0], &e);
    CHECK(ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_CONFIG && m.u.config.store_proto);
    CHECK(ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_DEBUG);
    store_zone_t z;
    rq_t rq[16];
    uint64_t bid = 1, cur = 100;
    const int ZA = 2000, ZB = 2001, ZC = 2002, ZD = 2003;
    char na[64], nb[64], nc[64], nd[64], ra[64], rb[64], rc[64], rd[64];
    pn_name(na, sizeof(na), ZA); pn_name(nb, sizeof(nb), ZB); pn_name(nc, sizeof(nc), ZC); pn_name(nd, sizeof(nd), ZD);       /* "m2000.test." ... */
    snprintf(ra, sizeof(ra), "m%04d.test", ZA); snprintf(rb, sizeof(rb), "m%04d.test", ZB); snprintf(rc, sizeof(rc), "m%04d.test", ZC); snprintf(rd, sizeof(rd), "m%04d.test", ZD);       /* (the names of the records: no dot) */
    pc_t c[4];

    /* -- zone C is in the store and in memory, with the stamp (1,10) */
    memset(c, 0, sizeof(c));
    c[0] = (pc_t){ .sid = p_sid(ZC), .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = 1, .time = 10 };  snprintf(c[0].name, sizeof(c[0].name), "%s", nc);
    p_batch_begin(a[0], &e, bid, KDB_BATCH_AUTO, 0);
    p_changes(a[0], &e, bid, ++cur, true, c, 1);
    p_batch_end(a[0], &e, bid++, 1, 0);
    CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS));
    CHECK(rq_collect(&fetchc, rq, 16, 1500) == 1 && rq_find(rq, 1, nc));
    send_zone(f[0], &e, nc, 1, rq[0].id, p_sid(ZC));
    CHECK(wait_rec(st, rc, STORE_STATE_STORED, 1, 1, false, 10000) && attach_mem(nc, 5000));

    /* -- round 1: two builders, each with a body in hand.  A: a new zone (no entry), the database changes it again in the window.  B: the database deletes it in the window. */
    memset(c, 0, sizeof(c));
    c[0] = (pc_t){ .sid = p_sid(ZA), .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = 1, .time = 10 };  snprintf(c[0].name, sizeof(c[0].name), "%s", na);
    c[1] = (pc_t){ .sid = p_sid(ZB), .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = 1, .time = 10 };  snprintf(c[1].name, sizeof(c[1].name), "%s", nb);
    p_batch_begin(a[0], &e, bid, KDB_BATCH_AUTO, 0);
    p_changes(a[0], &e, bid, ++cur, true, c, 2);
    p_batch_end(a[0], &e, bid++, 2, 0);
    CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS));
    int n = rq_collect(&fetchc, rq, 16, 1500);
    CHECK(n == 2 && rq_find(rq, n, na) && rq_find(rq, n, nb));
    hk_set(0, HK_UPSERT, na, p_sid(ZA), 2, 20);
    hk_set(1, HK_DELETE, nb, p_sid(ZB), 0, 0);
    atomic_store(&g_hk_arrived, 0);
    atomic_store(&g_hk_expect, 1);                                 /* (0.7 M3: with the store the thread that reads the stream installs the bodies, one after the other: one writer is in the window at a time) */
    const rq_t *qa = rq_find(rq, n, na), *qb = rq_find(rq, n, nb);
    if (qa && qb) {
        send_zone(f[0], &e, na, 1, qa->id, p_sid(ZA));
        send_zone(f[0], &e, nb, 1, qb->id, p_sid(ZB));
    }
    n = rq_collect(&fetchc, rq, 16, 3000);                               /* (A is asked for again, with the new stamp; B is gone and is not) */
    CHECK(n == 1 && rq_find(rq, n, na) && !rq_find(rq, n, nb));
    CHECK(!atomic_load(&g_hk_timeout) && atomic_load(&g_hk[0].mover_done) && atomic_load(&g_hk[1].mover_done));
    CHECK(zrec(st, ra, &z) && z.state == STORE_STATE_KNOWN && z.stamp_gen == 2 && z.stamp_time == 20);       /* (before: STORED, serial 1, under the stamp 2, not stale: the body of the stamp 1 was "current") */
    CHECK(!in_memory(na));
    CHECK(!zrec(st, rb, &z) && dbreg_lookup_entry("default", nb) == NULL);                                   /* (before: the deleted zone was written back) */
    qa = rq_find(rq, n, na);
    if (qa) send_zone(f[0], &e, na, 2, qa->id, p_sid(ZA));
    CHECK(wait_rec(st, ra, STORE_STATE_STORED, 2, 2, false, 10000) && attach_mem(na, 5000));
    CHECK(zrec(st, ra, &z) && z.stamp_time == 20);

    /* -- round 2: C is in memory (the body is installed into its entry in place).  The database changes it twice, the second time in the window: the store keeps the old image under the new stamp, marked stale,
     *    and the zone is asked for again.  D: the other writer comes while the commit holds the step, and waits for it (the record is stored under the stamp it was asked for, and then marked stale). */
    memset(c, 0, sizeof(c));
    c[0] = (pc_t){ .sid = p_sid(ZC), .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = 2, .time = 20 };  snprintf(c[0].name, sizeof(c[0].name), "%s", nc);
    c[1] = (pc_t){ .sid = p_sid(ZD), .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = 1, .time = 10 };  snprintf(c[1].name, sizeof(c[1].name), "%s", nd);
    p_batch_begin(a[0], &e, bid, KDB_BATCH_AUTO, 0);
    p_changes(a[0], &e, bid, ++cur, true, c, 2);
    p_batch_end(a[0], &e, bid++, 2, 0);
    CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS));
    n = rq_collect(&fetchc, rq, 16, 1500);
    CHECK(n == 2 && rq_find(rq, n, nc) && rq_find(rq, n, nd));
    hk_set(2, HK_UPSERT, nc, p_sid(ZC), 3, 30);
    hk_set(3, HK_INNER, nd, p_sid(ZD), 2, 20);
    atomic_store(&g_hk_arrived, 0);
    atomic_store(&g_hk_expect, 1);                                 /* (0.7 M3: with the store the thread that reads the stream installs the bodies, one after the other: one writer is in the window at a time) */
    const rq_t *qc = rq_find(rq, n, nc), *qd = rq_find(rq, n, nd);
    if (qc && qd) {
        send_zone(f[0], &e, nc, 2, qc->id, p_sid(ZC));
        send_zone(f[0], &e, nd, 1, qd->id, p_sid(ZD));
    }
    n = rq_collect(&fetchc, rq, 16, 3000);                               /* (C is asked for again with the stamp 3; D may be, when the other writer was done before the fetch ended) */
    CHECK(n >= 1 && n <= 2 && rq_find(rq, n, nc));
    CHECK(!atomic_load(&g_hk_timeout) && atomic_load(&g_hk[2].mover_done));
    CHECK(zrec(st, rc, &z) && z.state == STORE_STATE_STORED && z.serial == 1 && z.stamp_gen == 3 && z.stamp_time == 30 && (z.flags & STORE_F_STALE));       /* (before: serial 2, the body of the stamp 2, "current" under the stamp 3) */
    CHECK(in_memory(nc));
    CHECK(wait_rec(st, rd, STORE_STATE_STORED, 1, 2, true, 5000));                                            /* (D: put under the stamp 1, then the stamp 2 and stale; before: serial 1 under the stamp 2, not stale) */
    CHECK(atomic_load(&g_hk[3].blocked_seen));                                                               /* (the other writer had not finished when the builder left the step) */
    if (atomic_load(&g_hk[3].started)) pthread_join(g_hk[3].th, NULL);
    CHECK(atomic_load(&g_hk[3].mover_done));
    qc = rq_find(rq, n, nc);
    qd = rq_find(rq, n, nd);
    if (qc) send_zone(f[0], &e, nc, 3, qc->id, p_sid(ZC));
    CHECK(wait_rec(st, rc, STORE_STATE_STORED, 3, 3, false, 10000));
    if (!qd) {                                                           /* (D was not asked for again yet: a forced entry asks for it) */
        c[0] = (pc_t){ .sid = p_sid(ZD), .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = 2, .time = 20, .force = true };  snprintf(c[0].name, sizeof(c[0].name), "%s", nd);
        p_batch_begin(a[0], &e, bid, KDB_BATCH_AUTO, 0);
        p_changes(a[0], &e, bid, ++cur, true, c, 1);
        p_batch_end(a[0], &e, bid++, 1, 0);
        CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS));
        n = rq_collect(&fetchc, rq, 16, 1500);
        qd = rq_find(rq, n, nd);
        CHECK(qd != NULL);
    }
    if (qd) send_zone(f[0], &e, nd, 2, qd->id, p_sid(ZD));
    CHECK(wait_rec(st, rd, STORE_STATE_STORED, 2, 2, false, 10000));
    CHECK(zrec(st, rc, &z) && z.stamp_time == 30);

    /* -- round 2d (CI flake row 53, the fallback): the commit of D finds the records lock taken by another thread (held until the test has seen the fallback counted) when it comes to take it with its image staged.  It waits REC_STAGE_WAIT_MS, gives
     *    the stage up (ap_mu and io_hold are released: the writers of images go on) and takes the lock as before; the put writes the image inside it.  The commit is made, the store is consistent, a later put passes. */
    {
        store_stats_t ss0, ss1;
        store_stats(st, &ss0);
        memset(c, 0, sizeof(c));
        c[0] = (pc_t){ .sid = p_sid(ZD), .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = 3, .time = 30 };  snprintf(c[0].name, sizeof(c[0].name), "%s", nd);
        p_batch_begin(a[0], &e, bid, KDB_BATCH_AUTO, 0);
        p_changes(a[0], &e, bid, ++cur, true, c, 1);
        p_batch_end(a[0], &e, bid++, 1, 0);
        CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS));
        n = rq_collect(&fetchc, rq, 16, 1500);
        qd = rq_find(rq, n, nd);
        CHECK(n == 1 && qd != NULL);
        hk_set(8, HK_HOLD, nd, p_sid(ZD), 0, 0);
        if (qd) send_zone(f[0], &e, nd, 3, qd->id, p_sid(ZD));
        for (int t = 0; t < 1000; t++) {                                                                   /* (the holder lets go when the fallback is counted: the commit cannot have got the lock before) */
            store_stats(st, &ss1);
            if (ss1.stage_fallbacks > ss0.stage_fallbacks) break;
            usleep(10000);
        }
        db_store_test_rec_hold_release_join();
        CHECK(wait_rec(st, rd, STORE_STATE_STORED, 3, 3, false, 10000));
        CHECK(atomic_load(&g_hk[8].used) && atomic_load(&g_hk[8].mover_done));
        store_stats(st, &ss1);
        CHECK(ss1.stage_fallbacks == ss0.stage_fallbacks + 1 && ss1.stage_unused >= ss0.stage_unused + 1);
        store_check_report_t rep;
        CHECK(store_check(st, &rep) == 0 && rep.errors == 0);
        /* the writers of images are free: a put of the test thread passes (ap_mu was released by the builder) */
        store_meta_t pm;
        memset(&pm, 0, sizeof(pm));
        pm.serial = 77;
        pm.source = 0;
        uint32_t pz = 0;
        char big[64];
        memset(big, 'x', sizeof(big));
        CHECK(store_put(st, 0, "ap-free.test", 12, &pm, big, sizeof(big), &pz) == 0);
        CHECK(store_delete(st, pz) == 0);
    }

    /* -- round 3: a zone the store cannot name (the root zone) is a zone of the heap directory; its stamp is the entry's in the list of the Backend.  The same two cases. */
    {
        pc_t rc0[1];
        memset(rc0, 0, sizeof(rc0));
        rc0[0] = (pc_t){ .sid = 9100, .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = 1, .time = 5 };  snprintf(rc0[0].name, sizeof(rc0[0].name), ".");
        p_batch_begin(a[0], &e, bid, KDB_BATCH_AUTO, 0);
        p_changes(a[0], &e, bid, ++cur, true, rc0, 1);
        p_batch_end(a[0], &e, bid++, 1, 0);
        CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS));
        n = rq_collect_q(&fetchc, rq, 16, 10000, 300);
        CHECK(n == 1 && rq_find(rq, n, "."));
        hk_set(4, HK_UPSERT, ".", 9100, 2, 5);
        atomic_store(&g_hk_arrived, 0);
        atomic_store(&g_hk_expect, 1);
        if (n == 1) send_root_zone(f[0], &e, 1, rq[0].id, 9100);
        n = rq_collect(&fetchc, rq, 16, 3000);                           /* (the body of the stamp 1 is dropped; the zone is asked for again) */
        CHECK(n == 1 && rq_find(rq, n, "."));
        CHECK(atomic_load(&g_hk[4].mover_done) && dbreg_lookup_entry("default", ".") == NULL);       /* (before: the body was installed) */
        if (n == 1) send_root_zone(f[0], &e, 2, rq[0].id, 9100);
        int64_t sid;
        uint32_t sr = 0;
        bool have = false;
        for (int t = 0; t < 500 && !have; t++) { have = dbreg_zone_version("default", ".", &sid, &sr) && sr == 2; if (!have) usleep(10000); }
        CHECK(have && dbreg_lookup_entry("default", ".") != NULL);
        /* the database deletes the zone in the window: it stays deleted */
        rc0[0].gen = 3;
        p_batch_begin(a[0], &e, bid, KDB_BATCH_AUTO, 0);
        p_changes(a[0], &e, bid, ++cur, true, rc0, 1);
        p_batch_end(a[0], &e, bid++, 1, 0);
        CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS));
        n = rq_collect_q(&fetchc, rq, 16, 10000, 300);
        CHECK(n == 1 && rq_find(rq, n, "."));
        hk_set(5, HK_DELETE, ".", 9100, 0, 0);
        atomic_store(&g_hk_arrived, 0);
        atomic_store(&g_hk_expect, 1);
        if (n == 1) send_root_zone(f[0], &e, 3, rq[0].id, 9100);
        n = rq_collect(&fetchc, rq, 16, 1500);
        CHECK(n == 0);
        CHECK(atomic_load(&g_hk[5].mover_done) && dbreg_lookup_entry("default", ".") == NULL);
        db_recon_status_t rs;
        db_recon_status(&rs);
        CHECK(rs.nonstore == 0);
    }

    /* -- round 2b (S5 leftover c): C is in memory and stored.  The database changes it (the stamp 4); when the builder takes the step the record cannot be read (a damaged cell: the answer of the store is
     *    "gone").  The body was installed into the zone in memory, so the zone's element was marked busy for the install, and no commit follows: the mark must go (before: it stayed, and the zone could never be
     *    taken out of memory again).  */
    memset(c, 0, sizeof(c));
    c[0] = (pc_t){ .sid = p_sid(ZC), .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = 4, .time = 40 };  snprintf(c[0].name, sizeof(c[0].name), "%s", nc);
    p_batch_begin(a[0], &e, bid, KDB_BATCH_AUTO, 0);
    p_changes(a[0], &e, bid, ++cur, true, c, 1);
    p_batch_end(a[0], &e, bid++, 1, 0);
    CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS));
    n = rq_collect_q(&fetchc, rq, 16, 10000, 300);
    CHECK(n == 1 && rq_find(rq, n, nc));
    hk_set(6, HK_FAULT, nc, p_sid(ZC), 0, 0);
    qc = rq_find(rq, n, nc);
    if (qc) send_zone(f[0], &e, nc, 4, qc->id, p_sid(ZC));
    for (int t = 0; t < 500 && !atomic_load(&g_hk[6].used); t++) usleep(10000);
    CHECK(atomic_load(&g_hk[6].used));
    {
        bool unbusy = false;
        for (int t = 0; t < 300 && !unbusy; t++) {
            zref_t zr;
            unbusy = zref_of(nc, &zr) && zr.el && !(dbreg_test_flags("default", nc) & ZDIR_F_BUSY) && zr.entry && atomic_load(&zr.entry->serial) == 4;       /* (the body was installed in memory, and the mark is gone) */
            if (!unbusy) usleep(10000);
        }
        CHECK(unbusy);
    }
    atomic_store(&db_store_test_rec_fault_zone, NULL);

    /* -- round 2c (S5 leftover b): a body that is refused marks the store's record (it is not asked for again with this stamp) only when the record still has the stamp the body was asked for.  D: the database
     *    changes the zone again in the window (stamp 6): the refusal is not the newer version's, the record is not marked.  C: nothing moves: the record is marked. */
    memset(c, 0, sizeof(c));
    c[0] = (pc_t){ .sid = p_sid(ZD), .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = 5, .time = 50 };  snprintf(c[0].name, sizeof(c[0].name), "%s", nd);
    c[1] = (pc_t){ .sid = p_sid(ZC), .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = 7, .time = 70 };  snprintf(c[1].name, sizeof(c[1].name), "%s", nc);
    p_batch_begin(a[0], &e, bid, KDB_BATCH_AUTO, 0);
    p_changes(a[0], &e, bid, ++cur, true, c, 2);
    p_batch_end(a[0], &e, bid++, 2, 0);
    CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS));
    n = rq_collect(&fetchc, rq, 16, 1500);
    CHECK(n >= 2 && rq_find(rq, n, nc) && rq_find(rq, n, nd));
    hk_set(7, HK_UPSERT, nd, p_sid(ZD), 6, 60);
    atomic_store(&g_hk_arrived, 0);
    atomic_store(&g_hk_expect, 1);
    qc = rq_find(rq, n, nc);
    qd = rq_find(rq, n, nd);
    if (qd) send_bad_zone(f[0], &e, nd, 5, qd->id, p_sid(ZD));
    for (int t = 0; t < 500 && !atomic_load(&g_hk[7].mover_done); t++) usleep(10000);
    CHECK(atomic_load(&g_hk[7].mover_done));
    if (qc) send_bad_zone(f[0], &e, nc, 7, qc->id, p_sid(ZC));
    for (int t = 0; t < 500; t++) {
        char txt[200];
        if (dbreg_err_get("default", nc, 0xFFFFFFFFu, txt, sizeof(txt)) || (zrec(st, rc, &z) && (z.flags & STORE_F_REJECTED_NEW))) break;
        usleep(10000);
    }
    {
        char txt[200];
        usleep(200000);
        CHECK(zrec(st, rd, &z) && z.stamp_gen == 6 && z.stamp_time == 60 && !(z.flags & STORE_F_REJECTED_NEW));         /* (D: before: marked, and the stamp 6 was not asked for again) */
        CHECK(!dbreg_err_get_locked("default", nd, z.zid, txt, sizeof(txt)));                                                /* (and no text is kept for it: the record has another version now (L1)) */
        CHECK(zrec(st, rc, &z) && z.stamp_gen == 7 && (z.flags & STORE_F_REJECTED_NEW));                                     /* (C: the stamp is the one that was asked for) */
        CHECK(dbreg_err_get_locked("default", nc, z.zid, txt, sizeof(txt)) && strstr(txt, "SOA serial") != NULL);
    }
    n = rq_collect(&fetchc, rq, 16, 500);                                /* (what the background scan asked for meanwhile) */
    memset(c, 0, sizeof(c));                                             /* (D's body for the stamp 6 is asked for and sent, so that the zones are quiet for the next round) */
    c[0] = (pc_t){ .sid = p_sid(ZD), .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = 6, .time = 60, .force = true };  snprintf(c[0].name, sizeof(c[0].name), "%s", nd);
    p_batch_begin(a[0], &e, bid, KDB_BATCH_AUTO, 0);
    p_changes(a[0], &e, bid, ++cur, true, c, 1);
    p_batch_end(a[0], &e, bid++, 1, 0);
    CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS));
    n += rq_collect(&fetchc, rq + n, 16 - n, 1500);
    qd = rq_find(rq, n, nd);
    CHECK(qd != NULL);
    if (qd) send_zone(f[0], &e, nd, 6, qd->id, p_sid(ZD));
    CHECK(wait_rec(st, rd, STORE_STATE_STORED, 6, 6, false, 10000));
    n = rq_collect(&fetchc, rq, 16, 500);
    CHECK(n == 0 || (n == 1 && rq_find(rq, n, nc) == NULL));
    CHECK(!atomic_load(&g_hk_timeout));
    /* -- round 2d (0.7 review): a body refused for lack of memory (the check of its image had none: no verdict on it) does not mark the record: the body is asked for again and installed */
    {
        extern _Atomic int db_ingest_test_validate_oom;
        memset(c, 0, sizeof(c));
        c[0] = (pc_t){ .sid = p_sid(ZC), .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = 8, .time = 80 };  snprintf(c[0].name, sizeof(c[0].name), "%s", nc);
        p_batch_begin(a[0], &e, bid, KDB_BATCH_AUTO, 0);
        p_changes(a[0], &e, bid, ++cur, true, c, 1);
        p_batch_end(a[0], &e, bid++, 1, 0);
        CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS));
        n = rq_collect_q(&fetchc, rq, 16, 10000, 300);
        qc = rq_find(rq, n, nc);
        CHECK(qc != NULL);
        atomic_store(&db_ingest_test_validate_oom, 1);
        if (qc) send_zone(f[0], &e, nc, 8, qc->id, p_sid(ZC));
        for (int t = 0; t < 500 && atomic_load(&db_ingest_test_validate_oom) > 0; t++) usleep(10000);
        CHECK(atomic_load(&db_ingest_test_validate_oom) == 0);
        atomic_store(&db_ingest_test_validate_oom, 0);
        usleep(200000);
        CHECK(zrec(st, rc, &z) && z.stamp_gen == 8 && !(z.flags & STORE_F_REJECTED_NEW));
        /* the version is wanted still: a reload of the zone asks for it again, and the body is installed */
        memset(c, 0, sizeof(c));
        c[0] = (pc_t){ .sid = p_sid(ZC), .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = 8, .time = 80, .force = true };  snprintf(c[0].name, sizeof(c[0].name), "%s", nc);
        p_batch_begin(a[0], &e, bid, KDB_BATCH_AUTO, 0);
        p_changes(a[0], &e, bid, ++cur, true, c, 1);
        p_batch_end(a[0], &e, bid++, 1, 0);
        CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS));
        n = rq_collect_q(&fetchc, rq, 16, 10000, 300);
        qc = rq_find(rq, n, nc);
        CHECK(qc != NULL);
        if (qc) send_zone(f[0], &e, nc, 8, qc->id, p_sid(ZC));
        CHECK(wait_rec(st, rc, STORE_STATE_STORED, 8, 8, false, 10000));
        n = rq_collect(&fetchc, rq, 16, 500);
    }
    /* -- 0.7: this loader has no KDB_FEAT_BATCH_STATUS: a batch the store cannot make durable (its journal meets ENOSPC) is counted, but BATCH_RESULT has no tag 7
     *    (an older decoder would reject the unknown tag) */
    {
      db_recon_status_t rs0, rs1;
      db_recon_status(&rs0);
      atomic_store(&g_dbs_jw_nospc, 1);
      store_test_jw_fault = dbs_jw_fault;
      memset(c, 0, sizeof(c));
      c[0] = (pc_t){ .sid = p_sid(ZD), .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = 8, .time = 80 };  snprintf(c[0].name, sizeof(c[0].name), "%s", nd);
      p_batch_begin(a[0], &e, bid, KDB_BATCH_AUTO, 0);
      p_changes(a[0], &e, bid, ++cur, true, c, 1);
      p_batch_end(a[0], &e, bid, 1, 0);
      CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS) && m.u.batch_result.batch_id == bid && m.u.batch_result.store_error == 0);
      bid++;
      db_recon_status(&rs1);
      CHECK(rs1.batch_store_errors == rs0.batch_store_errors + 1 && rs1.batch_store_last == -ENOSPC);
      atomic_store(&g_dbs_jw_nospc, 0);
      store_stats_t ss;
      for (int w = 0; w < 5000; w++) { store_stats(st, &ss); if (ss.journal_state == STORE_JOURNAL_OK) break; usleep(1000); }
      CHECK(ss.journal_state == STORE_JOURNAL_OK);
      store_test_jw_fault = NULL;
    }
    gc_snapshot_wait_idle();                                             /* (the reclaim thread that the last delta started: joined, not left to the exit) */
    atomic_store(&store_test_prewrite_hook, NULL);
    {
        /* the images written inside the records lock are the ones the stage did not cover: dropped as another put's (mismatch) or given up on the lock (fallback, round 2d) */
        store_stats_t ss;
        store_stats(st, &ss);
        printf("  images written ahead of the writers' mutex: %d, of them inside the records lock: %d; staged %llu used %llu mismatches %llu unused %llu fallbacks %llu\n", atomic_load(&g_pw_total), atomic_load(&g_pw_in_lock),
               (unsigned long long)ss.stage_staged, (unsigned long long)ss.stage_used, (unsigned long long)ss.stage_mismatches, (unsigned long long)ss.stage_unused, (unsigned long long)ss.stage_fallbacks);
        CHECK(ss.stage_used > 0 && ss.stage_fallbacks >= 1);
        /* (a write inside the lock is a put that found no stage that was its own.  Not counted here, and not in this phase: the second put of a renamed domain (-EEXIST: dbreg_delete(), then store_put() again) and a
         * zone whose record changed between the stage and the lock so that the put's meta differs: that one is a mismatch, counted; a put of a zone that was never staged (no record, a full segment) writes no image
         * ahead at all.  A phase that did rename a domain would have to count those too.) */
        CHECK((uint64_t)atomic_load(&g_pw_in_lock) <= ss.stage_mismatches + ss.stage_fallbacks);
        CHECK(atomic_load(&g_pw_total) > atomic_load(&g_pw_in_lock));
    }
    db_store_batch_end();
    printf("%d checks, %d failed\n", g_checks, g_failed);
    fflush(stdout);
    test_exit(g_failed ? 1 : 0);
}

/* The ZONE_RESULTs with a source id (the answers to upserts with KDB_EF_HOLD that were not held) up to BATCH_RESULT: their number, or -1 (no BATCH_RESULT) */
/* the wait for the answer of a batch: BATCH_RESULT comes once the batch is durable (db_store_batch_end(): store_commit() waits for the flusher's fsync), and
 * under a loaded suite one fsync took more than 10 s (CI flakes row 91).  A late answer of an earlier batch is skipped by its batch id, so one slow
 * batch is one failure, not a cascade of every check after it */
#define STORE_IO_WAIT_MS 60000
static int p_result_holds(ch_t *mainc, kdb_msg_t *m, int ms, uint64_t want_bid, int64_t *sid, uint8_t *status, int max) {
    int n = 0;
    while (ch_next(mainc, m, ms)) {
        if (m->type == KDB_T_BATCH_RESULT) {
            if (m->u.batch_result.batch_id == want_bid) return n;
            printf("  (a late BATCH_RESULT of batch %llu skipped, waiting for %llu)\n", (unsigned long long)m->u.batch_result.batch_id, (unsigned long long)want_bid);
            n = 0;                                                   /* (its hold answers were the other batch's) */
            continue;
        }
        if (m->type == KDB_T_ZONE_RESULT && m->u.zone_result.has_source_id && n < max) {
            sid[n] = m->u.zone_result.source_id;
            status[n] = m->u.zone_result.status;
            n++;
        }
    }
    return -1;
}

/* is the record wanted by the scan of the wanted bodies (db_recon_scan() from the start of the store)? */
static bool scan_wants(int64_t sid) {
    uint32_t cur = 0;
    db_scan_item_t it;
    for (int guard = 0; guard < 1000; guard++) {
        const int rc = db_recon_scan(&cur, 4096, false, &it);
        if (rc == 0) return false;
        if (rc == 1 && it.source_id == sid) return true;
    }
    return false;
}

/* phase 12 (0.7, signer-wait with the store): an upsert with KDB_EF_HOLD.  A zone the store has an image of keeps it (the new stamp is recorded with STORE_F_SIGNER_HELD, nothing is asked for, no
 * answer); a zone it does not have is read as it is (asked for, and a ZONE_RESULT with its source id says the loader it does not wait); the version it has is nothing to wait for (UNCHANGED with the
 * source id).  An upsert without the flag releases a held record (asked for, the image of the new body clears the flag); a held record is not wanted by the scan until a loader connects again
 * (db_recon_held_reset()). */
static int run_signer_hold(const char *dir) {
    printf("[the store protocol: signer-wait, upserts with KDB_EF_HOLD (phase 12)]\n");
    char sdir[600];
    snprintf(sdir, sizeof(sdir), "%s/s", dir);
    static server_config_t cfg;
    char conf[2048];
    snprintf(conf, sizeof(conf),
             "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; store \"%s\"; store-mode map; "
             "store-threads 2; }; };\n"
             "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n", sdir);
    CHECK(parse_named_conf(conf, &cfg) == 0);
    atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
    rebuild_zone_db_from_config(&cfg, false);
    char msg[400];
    CHECK(db_store_frontend_open(&cfg.database, false, (uid_t)-1, (gid_t)-1, msg, sizeof(msg)) && db_store_dir_fd() >= 0);
    CHECK(db_store_start(&cfg) && db_store_enabled());
    store_t *st = db_store_handle();
    CHECK(st != NULL);
    int a[2], f[2], cs[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, a) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, f) == 0 && socketpair(AF_UNIX, SOCK_SEQPACKET, 0, cs) == 0);
    int ends[3] = { a[1], f[1], cs[1] };
    for (int i = 0; i < 3; i++) fcntl(ends[i], F_SETFL, fcntl(ends[i], F_GETFL, 0) | O_NONBLOCK);
    park_register_worker(0, -1);
    CHECK(db_ingest_start(a[1], cs[1], f[1]));
    static ch_t mainc, fetchc;
    ch_init(&mainc, a[0], KDB_FROM_BACKEND);
    ch_init_fetch(&fetchc, f[0], KDB_FROM_BACKEND);
    kdb_enc_t e;
    kdb_enc_init(&e);
    kdb_msg_t m;
    memset(&g_wctx, 0, sizeof(g_wctx));
    g_query_bg_fetch = no_bg_fetch;
    g_query_bg_attach = no_bg_fetch;
    kdb_enc_begin(&e, KDB_T_HELLO);
    kdb_enc_u16(&e, 1, KDB_VERSION); kdb_enc_str(&e, 2, "test-loader"); kdb_enc_str(&e, 3, "sqlite3"); kdb_enc_u32(&e, 4, 4242); kdb_enc_u32(&e, 5, (KDB_FEAT_STORE) | KDB_FEAT_IMAGE); kdb_enc_u32(&e, 6, ZONE_IMAGE_VERSION);
    kdb_enc_end(&e);
    ch_send(a[0], &e);
    CHECK(ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_CONFIG && m.u.config.store_proto);
    CHECK(ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_DEBUG);
    store_zone_t z;
    rq_t rq[16];
    int64_t hs[8];
    uint8_t hst[8];
    uint64_t bid = 1, cur = 100;
    const int ZH = 2100, ZN = 2101;
    char nh[64], nn[64], rh[64], rn[64];
    pn_name(nh, sizeof(nh), ZH); pn_name(nn, sizeof(nn), ZN);
    snprintf(rh, sizeof(rh), "m%04d.test", ZH); snprintf(rn, sizeof(rn), "m%04d.test", ZN);
    pc_t c[2];

    /* -- H is in the store with the stamp (1,10), serial 1 */
    memset(c, 0, sizeof(c));
    c[0] = (pc_t){ .sid = p_sid(ZH), .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = 1, .time = 10 };  snprintf(c[0].name, sizeof(c[0].name), "%s", nh);
    p_batch_begin(a[0], &e, bid, KDB_BATCH_AUTO, 0);
    p_changes(a[0], &e, bid, ++cur, true, c, 1);
    p_batch_end(a[0], &e, bid++, 1, 0);
    CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS));
    int n = rq_collect_q(&fetchc, rq, 16, 10000, 300);
    CHECK(n == 1 && rq_find(rq, n, nh));
    if (n == 1) send_zone(f[0], &e, nh, 1, rq[0].id, p_sid(ZH));
    CHECK(wait_rec(st, rh, STORE_STATE_STORED, 1, 1, false, 10000));

    /* -- held: H with the stamp (2,20) keeps its image; N (new to the store) is read as it is and answered */
    memset(c, 0, sizeof(c));
    c[0] = (pc_t){ .sid = p_sid(ZH), .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = 2, .time = 20, .hold = true };  snprintf(c[0].name, sizeof(c[0].name), "%s", nh);
    c[1] = (pc_t){ .sid = p_sid(ZN), .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = 1, .time = 10, .hold = true };  snprintf(c[1].name, sizeof(c[1].name), "%s", nn);
    p_batch_begin(a[0], &e, bid, KDB_BATCH_AUTO, 0);
    p_changes(a[0], &e, bid, ++cur, true, c, 2);
    p_batch_end(a[0], &e, bid++, 2, 0);
    int nhs = p_result_holds(&mainc, &m, STORE_IO_WAIT_MS, bid - 1, hs, hst, 8);
    CHECK(nhs == 1 && hs[0] == p_sid(ZN) && hst[0] == KDB_ST_APPLIED);
    if (nhs != 1) printf("  (hold answers: %d, first sid %lld)\n", nhs, nhs > 0 ? (long long)hs[0] : 0LL);
    n = rq_collect_q(&fetchc, rq, 16, 10000, 300);
    CHECK(n == 1 && rq_find(rq, n, nn) && !rq_find(rq, n, nh));
    if (n >= 1 && rq_find(rq, n, nn)) send_zone(f[0], &e, nn, 1, rq_find(rq, n, nn)->id, p_sid(ZN));
    CHECK(wait_rec(st, rn, STORE_STATE_STORED, 1, 1, false, 10000));
    CHECK(zrec(st, rh, &z) && z.state == STORE_STATE_STORED && z.serial == 1 && z.stamp_gen == 2 && z.stamp_time == 20 && (z.flags & STORE_F_SIGNER_HELD) && !(z.flags & STORE_F_STALE));
    CHECK(!scan_wants(p_sid(ZH)));                                      /* (held for this loader: the scan passes it) */

    /* -- again: H with the same stamp stays held (no answer, nothing asked for); N with the version it has is nothing to wait for (UNCHANGED) */
    p_batch_begin(a[0], &e, bid, KDB_BATCH_AUTO, 0);
    p_changes(a[0], &e, bid, ++cur, true, c, 2);
    p_batch_end(a[0], &e, bid++, 2, 0);
    nhs = p_result_holds(&mainc, &m, STORE_IO_WAIT_MS, bid - 1, hs, hst, 8);
    CHECK(nhs == 1 && hs[0] == p_sid(ZN) && hst[0] == KDB_ST_UNCHANGED);
    n = rq_collect(&fetchc, rq, 16, 1000);
    CHECK(n == 0);
    CHECK(zrec(st, rh, &z) && z.serial == 1 && z.stamp_gen == 2 && (z.flags & STORE_F_SIGNER_HELD));

    /* -- released: H without the flag, the stamp the record has: the body is asked for, the image of the new one clears the flag */
    c[0].hold = false;
    p_batch_begin(a[0], &e, bid, KDB_BATCH_AUTO, 0);
    p_changes(a[0], &e, bid, ++cur, true, c, 1);
    p_batch_end(a[0], &e, bid++, 1, 0);
    CHECK(p_result_holds(&mainc, &m, STORE_IO_WAIT_MS, bid - 1, hs, hst, 8) == 0);
    CHECK(zrec(st, rh, &z) && (z.flags & STORE_F_STALE) && !(z.flags & STORE_F_SIGNER_HELD));
    n = rq_collect_q(&fetchc, rq, 16, 10000, 300);
    CHECK(n == 1 && rq_find(rq, n, nh));
    if (n == 1) send_zone(f[0], &e, nh, 2, rq[0].id, p_sid(ZH));
    CHECK(wait_rec(st, rh, STORE_STATE_STORED, 2, 2, false, 10000));
    CHECK(zrec(st, rh, &z) && !(z.flags & STORE_F_SIGNER_HELD));

    /* -- held again (3,30), then a new loader: the held record is wanted by the scan (the version is read as it is) */
    c[0].hold = true;
    c[0].gen = 3;
    c[0].time = 30;
    p_batch_begin(a[0], &e, bid, KDB_BATCH_AUTO, 0);
    p_changes(a[0], &e, bid, ++cur, true, c, 1);
    p_batch_end(a[0], &e, bid++, 1, 0);
    CHECK(p_result_holds(&mainc, &m, STORE_IO_WAIT_MS, bid - 1, hs, hst, 8) == 0);
    CHECK(zrec(st, rh, &z) && z.serial == 2 && z.stamp_gen == 3 && (z.flags & STORE_F_SIGNER_HELD));
    CHECK(!scan_wants(p_sid(ZH)));
    db_recon_held_reset();                                              /* (what the HELLO of a loader did before 0.7 (d)) */
    CHECK(scan_wants(p_sid(ZH)));

    /* -- 0.7 (d): the HELLO of a new loader carries the holds of before it (db_recon_held_carry()).  H is held again for the loader before (a hold, then the bits of a new loader) */
    p_batch_begin(a[0], &e, bid, KDB_BATCH_AUTO, 0);
    p_changes(a[0], &e, bid, ++cur, true, c, 1);
    p_batch_end(a[0], &e, bid++, 1, 0);
    CHECK(p_result_holds(&mainc, &m, STORE_IO_WAIT_MS, bid - 1, hs, hst, 8) == 0);
    CHECK(zrec(st, rh, &z) && (z.flags & STORE_F_SIGNER_HELD) && z.stamp_gen == 3);
    db_recon_held_carry();
    CHECK(!scan_wants(p_sid(ZH)));                                      /* (carried: the scan passes it until the first batch has said which zones wait) */
    /* an entry without the flag (the drain or the pass of a start) records the stamp and does not let go of the hold */
    c[0].hold = false;
    c[0].gen = 4;
    c[0].time = 40;
    p_batch_begin(a[0], &e, bid, KDB_BATCH_STARTUP, 0);
    p_changes(a[0], &e, bid, ++cur, true, c, 1);
    p_batch_end(a[0], &e, bid++, 1, 0);
    CHECK(p_result_holds(&mainc, &m, STORE_IO_WAIT_MS, bid - 1, hs, hst, 8) == 0);
    CHECK(rq_collect(&fetchc, rq, 16, 1000) == 0);
    CHECK(zrec(st, rh, &z) && z.serial == 2 && z.stamp_gen == 4 && (z.flags & STORE_F_SIGNER_HELD) && !(z.flags & STORE_F_STALE));
    CHECK(!scan_wants(p_sid(ZH)));
    /* the entry with the flag confirms it; the end of the batch (BATCH_END KDB_BEF_SIGNER_SET) ends the carry: H stays held for this loader */
    db_recon_status_t rst;
    db_recon_status(&rst);
    const uint64_t carried0 = rst.signer_carried;
    c[0].hold = true;
    p_batch_begin(a[0], &e, bid, KDB_BATCH_STARTUP, 0);
    p_changes(a[0], &e, bid, ++cur, true, c, 1);
    kdb_enc_begin(&e, KDB_T_BATCH_END);
    kdb_enc_u64(&e, 1, bid++); kdb_enc_u32(&e, 2, 1); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0); kdb_enc_u8(&e, 5, KDB_BEF_SIGNER_SET);
    kdb_enc_end(&e);
    ch_send(a[0], &e);
    CHECK(p_result_holds(&mainc, &m, STORE_IO_WAIT_MS, bid - 1, hs, hst, 8) == 0);
    db_recon_status(&rst);
    CHECK(rst.signer_carried == carried0 + 1);
    CHECK(db_recon_held_carry_end() == 0);                              /* (the batch end ended it already) */
    CHECK(!scan_wants(p_sid(ZH)));
    CHECK(rq_collect(&fetchc, rq, 16, 1000) == 0);
    /* a carry that nobody confirms: its end lets go of the hold, the scan asks for the body (read as it is) */
    db_recon_held_carry();
    CHECK(!scan_wants(p_sid(ZH)));
    CHECK(db_recon_held_carry_end() == 0);
    CHECK(scan_wants(p_sid(ZH)));
    db_recon_held_carry();
    db_recon_held_reset();                                              /* (a reset ends a carry as well) */
    CHECK(scan_wants(p_sid(ZH)));

    /* -- review of 2026-12-11 (round 2): entries without a stamp (a source with karidns_zone_state but without karidns_changes is listed as a plain source, its SOA serials compared: every
     *    pass of an auto batch names the waiting zones again with KDB_EF_HOLD).  A held record that such an entry holds again is not written again: before the fix every pass wrote the stamp
     *    (0, 0) to it (a journal record) and counted one more hold (store.recon.signer.held).  An entry without the flag and with the serial the record has lets the hold go (the body is read). */
    const int ZP = 2102;
    char np_[64], rp[64];
    pn_name(np_, sizeof(np_), ZP);
    snprintf(rp, sizeof(rp), "m%04d.test", ZP);
    memset(c, 0, sizeof(c));
    c[0] = (pc_t){ .sid = p_sid(ZP), .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = 1, .time = 10 };  snprintf(c[0].name, sizeof(c[0].name), "%s", np_);
    p_batch_begin(a[0], &e, bid, KDB_BATCH_AUTO, 0);
    p_changes(a[0], &e, bid, ++cur, true, c, 1);
    p_batch_end(a[0], &e, bid++, 1, 0);
    CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS));
    n = rq_collect_q(&fetchc, rq, 16, 10000, 300);
    CHECK(rq_find(rq, n, np_));                                         /* (and H, which the scan wants since the reset above: its body too) */
    if (rq_find(rq, n, np_)) send_zone(f[0], &e, np_, 1, rq_find(rq, n, np_)->id, p_sid(ZP));
    if (rq_find(rq, n, nh)) send_zone(f[0], &e, nh, 2, rq_find(rq, n, nh)->id, p_sid(ZH));
    CHECK(wait_rec(st, rp, STORE_STATE_STORED, 1, 1, false, 10000));
    c[0] = (pc_t){ .sid = p_sid(ZP), .op = KDB_CH_UPSERT, .has_name = true, .hold = true, .has_serial = true, .serial = 2 };  snprintf(c[0].name, sizeof(c[0].name), "%s", np_);
    db_recon_status(&rst);
    const uint64_t held0 = rst.signer_held;
    for (int k = 0; k < 2; k++) {                                       /* (the same pass twice: the waiting zone is named again) */
        /* (before the second pass the record gets a stamp of its own, 7/70, keeping the hold: a write of the held record shows as the stamp 0 again) */
        if (k == 1) CHECK(zrec(st, rp, &z) && store_set_stamp(st, z.zid, 7, 70, 0, 0) == 0);
        p_batch_begin(a[0], &e, bid, KDB_BATCH_AUTO, 0);
        p_changes(a[0], &e, bid, ++cur, true, c, 1);
        p_batch_end(a[0], &e, bid++, 1, 0);
        nhs = p_result_holds(&mainc, &m, STORE_IO_WAIT_MS, bid - 1, hs, hst, 8);
        CHECK_MSG(nhs == 0, "an unstamped hold (pass %d): %d hold answer(s)", k + 1, nhs);
        CHECK(zrec(st, rp, &z) && z.state == STORE_STATE_STORED && z.serial == 1 && (z.flags & STORE_F_SIGNER_HELD) && !(z.flags & STORE_F_STALE));
    }
    CHECK_MSG(rq_collect(&fetchc, rq, 16, 1000) == 0, "an unstamped hold: the held version was asked for");
    db_recon_status(&rst);
    CHECK_MSG(rst.signer_held == held0 + 1, "an unstamped hold named twice: store.recon.signer.held moved by %llu (want 1)", (unsigned long long)(rst.signer_held - held0));
    CHECK_MSG(zrec(st, rp, &z) && z.stamp_gen == 7 && z.stamp_time == 70, "an unstamped hold named twice: the held record was written again (stamp %llu/%llu, want 7/70)",
              (unsigned long long)z.stamp_gen, (unsigned long long)z.stamp_time);
    c[0].hold = false;                                                  /* (the signer has signed it: no flag; the serial the record has, a plain pass cannot tell more) */
    c[0].serial = 1;
    p_batch_begin(a[0], &e, bid, KDB_BATCH_AUTO, 0);
    p_changes(a[0], &e, bid, ++cur, true, c, 1);
    p_batch_end(a[0], &e, bid++, 1, 0);
    CHECK(p_result_holds(&mainc, &m, STORE_IO_WAIT_MS, bid - 1, hs, hst, 8) == 0);
    CHECK(zrec(st, rp, &z) && !(z.flags & STORE_F_SIGNER_HELD));
    n = rq_collect_q(&fetchc, rq, 16, 10000, 300);
    CHECK_MSG(n == 1 && rq_find(rq, n, np_), "the released hold: %d fetch request(s)", n);
    if (n >= 1 && rq_find(rq, n, np_)) send_zone(f[0], &e, np_, 2, rq_find(rq, n, np_)->id, p_sid(ZP));
    CHECK(wait_rec(st, rp, STORE_STATE_STORED, 2, 0, false, 10000));     /* (the entry's stamp: none) */
    CHECK(zrec(st, rp, &z) && !(z.flags & STORE_F_SIGNER_HELD));

    /* -- the same entries as the loader sends them: MANIFEST pages of a plain pass (KDB_MF_PLAIN; db_recon_entry_n() of the reconcile thread).  Q (stored, serial 1) waits: held once, not
     *    written again by the next pass.  P (stored, serial 2) is named with the flag and the serial it has: the version here is the one in the database, nothing to wait for, so it is not
     *    held (before: the stamp 0 and STORE_F_SIGNER_HELD were written, counted, and its release read a body that was here).  Then Q, held and STALE, is named without the flag and
     *    without a serial: the hold is let go and its body asked for (before: PENDING, the record stayed held and the scan passed it).  (The pass lists P and Q only: the other zones
     *    of this test are swept.) */
    const int ZQ = 2103;
    char nq_[64], rq_[64];
    pn_name(nq_, sizeof(nq_), ZQ);
    snprintf(rq_, sizeof(rq_), "m%04d.test", ZQ);
    memset(c, 0, sizeof(c));
    c[0] = (pc_t){ .sid = p_sid(ZQ), .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = 1, .time = 10 };  snprintf(c[0].name, sizeof(c[0].name), "%s", nq_);
    p_batch_begin(a[0], &e, bid, KDB_BATCH_AUTO, 0);
    p_changes(a[0], &e, bid, ++cur, true, c, 1);
    p_batch_end(a[0], &e, bid++, 1, 0);
    CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS));
    n = rq_collect_q(&fetchc, rq, 16, 10000, 300);
    CHECK(rq_find(rq, n, nq_));
    if (rq_find(rq, n, nq_)) send_zone(f[0], &e, nq_, 1, rq_find(rq, n, nq_)->id, p_sid(ZQ));
    CHECK(wait_rec(st, rq_, STORE_STATE_STORED, 1, 1, false, 10000));
    pz_t pz[2];
    memset(pz, 0, sizeof(pz));
    pz[0] = (pz_t){ .sid = p_sid(ZP), .kind = KDB_ZK_PRIMARY, .hold = true, .has_serial = true, .serial = 2 };  snprintf(pz[0].name, sizeof(pz[0].name), "%s", np_);
    pz[1] = (pz_t){ .sid = p_sid(ZQ), .kind = KDB_ZK_PRIMARY, .hold = true, .has_serial = true, .serial = 2 };  snprintf(pz[1].name, sizeof(pz[1].name), "%s", nq_);
    db_recon_status(&rst);
    const uint64_t held1 = rst.signer_held;
    for (int k = 0; k < 2; k++) {
        if (k == 1) CHECK(zrec(st, rq_, &z) && store_set_stamp(st, z.zid, 7, 70, 0, 0) == 0);      /* (as above: a write of the held record shows as the stamp 0 again) */
        p_batch_begin(a[0], &e, bid, KDB_BATCH_AUTO, 0);
        p_plain_pass(a[0], &e, bid, pz, 2);
        p_batch_end(a[0], &e, bid++, 2, 0);
        CHECK(p_result(&mainc, &m, STORE_IO_WAIT_MS));
        CHECK_MSG(zrec(st, rq_, &z) && z.state == STORE_STATE_STORED && z.serial == 1 && (z.flags & STORE_F_SIGNER_HELD), "a plain pass (%d): Q is not held (flags 0x%x)", k + 1, (unsigned)z.flags);
        CHECK_MSG(zrec(st, rp, &z) && z.state == STORE_STATE_STORED && z.serial == 2 && !(z.flags & STORE_F_SIGNER_HELD),
                  "a plain pass (%d): P, whose version is the database's, was held (flags 0x%x, stamp %llu/%llu)", k + 1, (unsigned)z.flags, (unsigned long long)z.stamp_gen,
                  (unsigned long long)z.stamp_time);
    }
    CHECK_MSG(zrec(st, rq_, &z) && z.stamp_gen == 7 && z.stamp_time == 70, "a plain pass named the held Q again: written again (stamp %llu/%llu, want 7/70)",
              (unsigned long long)z.stamp_gen, (unsigned long long)z.stamp_time);
    db_recon_status(&rst);
    CHECK_MSG(rst.signer_held == held1 + 1, "two plain passes: store.recon.signer.held moved by %llu (want 1: Q once, P never)", (unsigned long long)(rst.signer_held - held1));
    n = rq_collect(&fetchc, rq, 16, 1000);
    CHECK_MSG(n == 0, "two plain passes: %d fetch request(s) (P or the held Q was asked for)", n);
    /* Q held and STALE (a newer version asked for before the hold), named without the flag and without a serial */
    CHECK(zrec(st, rq_, &z) && store_set_stamp(st, z.zid, 7, 70, STORE_F_STALE, 0) == 0);
    CHECK(zrec(st, rq_, &z) && (z.flags & STORE_F_SIGNER_HELD) && (z.flags & STORE_F_STALE));
    pz[0].hold = false;
    pz[1].hold = false;
    pz[1].has_serial = false;
    p_batch_begin(a[0], &e, bid, KDB_BATCH_AUTO, 0);
    p_plain_pass(a[0], &e, bid, pz, 2);
    p_batch_end(a[0], &e, bid++, 2, 0);
    CHECK(p_result(&mainc, &m, STORE_IO_WAIT_MS));
    CHECK_MSG(zrec(st, rq_, &z) && !(z.flags & STORE_F_SIGNER_HELD), "Q released by an entry without the flag and without a serial: still held (flags 0x%x)", (unsigned)z.flags);
    n = rq_collect_q(&fetchc, rq, 16, 10000, 300);
    CHECK_MSG(rq_find(rq, n, nq_) != NULL, "the released Q: %d fetch request(s), none for it", n);
    if (rq_find(rq, n, nq_)) send_zone(f[0], &e, nq_, 2, rq_find(rq, n, nq_)->id, p_sid(ZQ));
    CHECK(wait_rec(st, rq_, STORE_STATE_STORED, 2, 0, false, 10000));
    CHECK(zrec(st, rq_, &z) && !(z.flags & STORE_F_SIGNER_HELD));
    gc_snapshot_wait_idle();
    db_store_batch_end();
    printf("%d checks, %d failed\n", g_checks, g_failed);
    fflush(stdout);
    test_exit(g_failed ? 1 : 0);
}

/* signer-wait: a hold upsert for a zone, a batch of its own; the hold answers (ZONE_RESULT with a source id) up to BATCH_RESULT */
static int p_hold_batch(int fd, ch_t *mainc, kdb_enc_t *e, uint64_t *bid, uint64_t *cur, const char *name, int64_t sid, uint64_t gen, bool hold, int64_t *hs, uint8_t *hst) {
    pc_t c;
    memset(&c, 0, sizeof(c));
    c = (pc_t){ .sid = sid, .op = KDB_CH_UPSERT, .has_name = true, .stamped = true, .gen = gen, .time = gen * 10, .hold = hold };
    snprintf(c.name, sizeof(c.name), "%s", name);
    kdb_msg_t m;
    p_batch_begin(fd, e, *bid, KDB_BATCH_AUTO, 0);
    p_changes(fd, e, *bid, ++*cur, true, &c, 1);
    p_batch_end(fd, e, (*bid)++, 1, 0);
    return p_result_holds(mainc, &m, STORE_IO_WAIT_MS, *bid - 1, hs, hst, 8);
}

/* the zone is in the store with the stamp (1,10), serial 1, and in memory (attached by a worker; store-mode copy: the version is a copy of the image) */
static bool p_stored_resident(int fd, ch_t *mainc, ch_t *fetchc, kdb_enc_t *e, store_t *st, uint64_t *bid, uint64_t *cur, int i) {
    char n[64], r[64];
    pn_name(n, sizeof(n), i);
    snprintf(r, sizeof(r), "m%04d.test", i);
    int64_t hs[8];
    uint8_t hst[8];
    if (p_hold_batch(fd, mainc, e, bid, cur, n, p_sid(i), 1, false, hs, hst) != 0) return false;
    rq_t rq[4];
    const int k = rq_collect(fetchc, rq, 4, 1500);
    if (k != 1 || !rq_find(rq, k, n)) return false;
    send_zone(fetchc->fd, e, n, 1, rq[0].id, p_sid(i));
    if (!wait_rec(st, r, STORE_STATE_STORED, 1, 1, false, 10000)) return false;
    park_key_t pk;
    for (int t = 0; t < 50 && !in_memory(n); t++) (void)attach_by_worker(n, &pk);
    return in_memory(n);
}

/* the scrub or the cleaner found the image damaged (dns_store.c zone_make_known_locked()): the record is KNOWN with what it had (stamp, flags, serial); the version in memory is a copy and stays */
static bool p_image_lost(store_t *st, const char *r) {
    store_zone_t z;
    if (!zrec(st, r, &z) || z.state != STORE_STATE_STORED) return false;
    store_meta_t m;
    memset(&m, 0, sizeof(m));
    m.source_id = z.source_id;
    m.source = z.source;
    m.flags = z.flags;
    m.serial = z.serial;
    m.settings = z.settings;
    m.stamp_gen = z.stamp_gen;
    m.stamp_time = z.stamp_time;
    memcpy(m.digest, z.digest, STORE_DIGEST_LEN);
    return store_set_known(st, z.view, r, strlen(r), &m, NULL) == 0 && zrec(st, r, &z) && z.state == STORE_STATE_KNOWN;
}

static bool p_backed_any(const zone_version_t *v) { (void)v; return true; }

/* the serial the directory has for the zone (the version served) */
static uint32_t p_served(const char *zone) {
    int64_t sid = 0;
    uint32_t sr = 0;
    return dbreg_zone_version("default", zone, &sid, &sr) ? sr : 0;
}

/* phase 13 (0.7, signer-wait: what the signer has not signed is not served while a signed version is here; store-mode copy).  An upsert with KDB_EF_HOLD keeps the signed version whatever the
 * record says: (a) a KNOWN record whose image was lost while the zone is in memory (the scrub, the cleaner, a degraded store): the version in memory is held (not evicted, a fetched body of the held
 * version does not replace it) and nothing is asked for; (b) a STALE record (the newer body that was asked for is dropped when it comes) and a refused version (REJECTED_NEW).  Without a signed
 * version (a new zone; a zone held in memory whose version was then taken out by force and that a query reads) the version is served as it is and marked STORE_F_SIGNER_UNSIGNED: the counters,
 * karictl dbstatus.  Before the fix (a) and (b) asked for the held body (the hold answer APPLIED, a fetch request) and nothing was marked. */
static int run_signer_presign(const char *dir) {
    printf("[the store protocol: signer-wait keeps the signed version, says when there is none (phase 13)]\n");
    char sdir[600];
    snprintf(sdir, sizeof(sdir), "%s/s", dir);
    static server_config_t cfg;
    char conf[2048];
    snprintf(conf, sizeof(conf),
             "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; store \"%s\"; store-mode copy; "
             "store-threads 2; }; };\n"
             "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n", sdir);
    CHECK(parse_named_conf(conf, &cfg) == 0);
    atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
    rebuild_zone_db_from_config(&cfg, false);
    char msg[400];
    CHECK(db_store_frontend_open(&cfg.database, false, (uid_t)-1, (gid_t)-1, msg, sizeof(msg)) && db_store_dir_fd() >= 0);
    CHECK(db_store_start(&cfg) && db_store_enabled());
    store_t *st = db_store_handle();
    CHECK(st != NULL);
    int a[2], f[2], cs[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, a) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, f) == 0 && socketpair(AF_UNIX, SOCK_SEQPACKET, 0, cs) == 0);
    int ends[3] = { a[1], f[1], cs[1] };
    for (int i = 0; i < 3; i++) fcntl(ends[i], F_SETFL, fcntl(ends[i], F_GETFL, 0) | O_NONBLOCK);
    park_register_worker(0, -1);
    CHECK(db_ingest_start(a[1], cs[1], f[1]));
    static ch_t mainc, fetchc;
    ch_init(&mainc, a[0], KDB_FROM_BACKEND);
    ch_init_fetch(&fetchc, f[0], KDB_FROM_BACKEND);
    kdb_enc_t e;
    kdb_enc_init(&e);
    kdb_msg_t m;
    memset(&g_wctx, 0, sizeof(g_wctx));
    g_query_bg_fetch = no_bg_fetch;
    g_query_bg_attach = no_bg_fetch;
    kdb_enc_begin(&e, KDB_T_HELLO);
    kdb_enc_u16(&e, 1, KDB_VERSION); kdb_enc_str(&e, 2, "test-loader"); kdb_enc_str(&e, 3, "sqlite3"); kdb_enc_u32(&e, 4, 4242); kdb_enc_u32(&e, 5, (KDB_FEAT_STORE) | KDB_FEAT_IMAGE); kdb_enc_u32(&e, 6, ZONE_IMAGE_VERSION);
    kdb_enc_end(&e);
    ch_send(a[0], &e);
    CHECK(ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_CONFIG && m.u.config.store_proto);
    CHECK(ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_DEBUG);
    store_zone_t z;
    rq_t rq[16];
    int64_t hs[8];
    uint8_t hst[8];
    uint64_t bid = 1, cur = 100;
    int n, nhs;
    db_recon_status_t rs;
    char sbuf[4096];
    const int ZK = 2200, ZS = 2201, ZR = 2202, ZN = 2203, ZL = 2204;
    char nk[64], ns[64], nr[64], nn[64], nl[64], rk[64], rs_[64], rr[64], rn[64], rl[64];
    pn_name(nk, sizeof(nk), ZK); pn_name(ns, sizeof(ns), ZS); pn_name(nr, sizeof(nr), ZR); pn_name(nn, sizeof(nn), ZN); pn_name(nl, sizeof(nl), ZL);
    snprintf(rk, sizeof(rk), "m%04d.test", ZK); snprintf(rs_, sizeof(rs_), "m%04d.test", ZS); snprintf(rr, sizeof(rr), "m%04d.test", ZR);
    snprintf(rn, sizeof(rn), "m%04d.test", ZN); snprintf(rl, sizeof(rl), "m%04d.test", ZL);

    /* -- (a) K: stored, in memory, its image lost (KNOWN); a held version (2,20) keeps the version in memory */
    CHECK(p_stored_resident(a[0], &mainc, &fetchc, &e, st, &bid, &cur, ZK));
    CHECK(p_image_lost(st, rk) && in_memory(nk) && p_served(nk) == 1);
    nhs = p_hold_batch(a[0], &mainc, &e, &bid, &cur, nk, p_sid(ZK), 2, true, hs, hst);
    CHECK_MSG(nhs == 0, "a KNOWN record whose version is in memory: %d hold answer(s) (the held body was asked for)", nhs);
    n = rq_collect(&fetchc, rq, 16, 1000);
    CHECK_MSG(n == 0, "a KNOWN record whose version is in memory: %d fetch request(s) for the held version", n);
    CHECK(zrec(st, rk, &z) && z.state == STORE_STATE_KNOWN && z.stamp_gen == 2 && (z.flags & STORE_F_SIGNER_HELD) && !(z.flags & STORE_F_SIGNER_UNSIGNED));
    CHECK(in_memory(nk) && p_served(nk) == 1 && !scan_wants(p_sid(ZK)));
    CHECK_MSG(!dbreg_test_evict("default", nk), "the held version in memory was taken out");        /* (held as a pinned zone is) */
    CHECK(in_memory(nk));
    db_recon_status(&rs);
    CHECK(rs.signer_held == 1 && rs.signer_held_mem == 1 && rs.signer_unsigned == 0);
    CHECK(db_ingest_status(nk, "default", sbuf, sizeof(sbuf)) > 0 && strstr(sbuf, "the version in memory (held there) keeps serving") != NULL);
    /* a body of the held version that comes anyway is not installed into the version in memory (job_execute(); a request made before the hold is dropped by its stamp already) */
    CHECK(db_store_signer_keeps("default", nk));
    CHECK(zrec(st, rk, &z) && z.state == STORE_STATE_KNOWN && (z.flags & STORE_F_SIGNER_HELD));
    /* released (no flag, the stamp the record has): asked for, installed, the hold of the version in memory let go */
    nhs = p_hold_batch(a[0], &mainc, &e, &bid, &cur, nk, p_sid(ZK), 2, false, hs, hst);
    CHECK(nhs == 0);
    n = rq_collect_q(&fetchc, rq, 16, 10000, 300);
    CHECK(n == 1 && rq_find(rq, n, nk));
    if (n == 1) send_zone(f[0], &e, nk, 2, rq[0].id, p_sid(ZK));
    CHECK(wait_rec(st, rk, STORE_STATE_STORED, 2, 2, false, 10000));
    CHECK(zrec(st, rk, &z) && !(z.flags & (STORE_F_SIGNER_HELD | STORE_F_SIGNER_UNSIGNED)));
    CHECK(!db_store_signer_keeps("default", nk));
    for (int t = 0; t < 500 && p_served(nk) != 2; t++) usleep(10000);
    CHECK(p_served(nk) == 2);

    /* -- (b) S: STALE (the body of (2,20) asked for, not here yet); a held version (3,30) keeps the image, and the body of (2,20) that comes late is dropped */
    CHECK(p_stored_resident(a[0], &mainc, &fetchc, &e, st, &bid, &cur, ZS));
    nhs = p_hold_batch(a[0], &mainc, &e, &bid, &cur, ns, p_sid(ZS), 2, false, hs, hst);
    n = rq_collect_q(&fetchc, rq, 16, 10000, 300);
    CHECK(nhs == 0 && n == 1 && rq_find(rq, n, ns));
    const uint64_t late = n == 1 ? rq[0].id : 0;
    CHECK(zrec(st, rs_, &z) && z.state == STORE_STATE_STORED && (z.flags & STORE_F_STALE));
    nhs = p_hold_batch(a[0], &mainc, &e, &bid, &cur, ns, p_sid(ZS), 3, true, hs, hst);
    CHECK_MSG(nhs == 0, "a STALE record: %d hold answer(s)", nhs);
    n = rq_collect(&fetchc, rq, 16, 1000);
    CHECK_MSG(n == 0, "a STALE record: %d fetch request(s) for the held version", n);
    CHECK(zrec(st, rs_, &z) && z.state == STORE_STATE_STORED && z.serial == 1 && z.stamp_gen == 3 && (z.flags & STORE_F_SIGNER_HELD) && !(z.flags & STORE_F_STALE));
    CHECK(!scan_wants(p_sid(ZS)));
    if (late) send_zone(f[0], &e, ns, 2, late, p_sid(ZS));
    for (int t = 0; t < 50; t++) usleep(10000);                        /* (a window: the late body must NOT be stored) */
    CHECK(zrec(st, rs_, &z) && z.serial == 1 && (z.flags & STORE_F_SIGNER_HELD));

    /* -- (b) R: the version (2,20) is refused (REJECTED_NEW); a held version (3,30) keeps the image */
    CHECK(p_stored_resident(a[0], &mainc, &fetchc, &e, st, &bid, &cur, ZR));
    nhs = p_hold_batch(a[0], &mainc, &e, &bid, &cur, nr, p_sid(ZR), 2, false, hs, hst);
    n = rq_collect_q(&fetchc, rq, 16, 10000, 300);
    CHECK(nhs == 0 && n == 1 && rq_find(rq, n, nr));
    if (n == 1) send_bad_zone(f[0], &e, nr, 2, rq[0].id, p_sid(ZR));
    bool rej = false;
    for (int t = 0; t < 1000 && !rej; t++) {
        rej = zrec(st, rr, &z) && (z.flags & STORE_F_REJECTED_NEW);
        if (!rej) usleep(10000);
    }
    CHECK(rej);
    nhs = p_hold_batch(a[0], &mainc, &e, &bid, &cur, nr, p_sid(ZR), 3, true, hs, hst);
    CHECK_MSG(nhs == 0, "a refused version: %d hold answer(s)", nhs);
    n = rq_collect(&fetchc, rq, 16, 1000);
    CHECK_MSG(n == 0, "a refused version: %d fetch request(s) for the held version", n);
    CHECK(zrec(st, rr, &z) && z.state == STORE_STATE_STORED && z.serial == 1 && z.stamp_gen == 3 && (z.flags & STORE_F_SIGNER_HELD) && !(z.flags & STORE_F_REJECTED_NEW));
    db_recon_status(&rs);
    CHECK(rs.signer_held == 3 && rs.signer_held_mem == 1 && rs.signer_unsigned == 0);

    /* -- B, N: new to the Backend: read as it is (answered, asked for), marked; the image keeps the mark; a held version of it later keeps that image (still marked: it is not signed either) */
    nhs = p_hold_batch(a[0], &mainc, &e, &bid, &cur, nn, p_sid(ZN), 1, true, hs, hst);
    CHECK(nhs == 1 && hs[0] == p_sid(ZN) && hst[0] == KDB_ST_APPLIED);
    n = rq_collect_q(&fetchc, rq, 16, 10000, 300);
    CHECK(n == 1 && rq_find(rq, n, nn));
    CHECK_MSG(zrec(st, rn, &z) && (z.flags & STORE_F_SIGNER_UNSIGNED), "a new zone of the signer is not marked (flags 0x%x)", (unsigned)z.flags);
    if (n == 1) send_zone(f[0], &e, nn, 1, rq[0].id, p_sid(ZN));
    CHECK(wait_rec(st, rn, STORE_STATE_STORED, 1, 1, false, 10000));
    CHECK(zrec(st, rn, &z) && (z.flags & STORE_F_SIGNER_UNSIGNED));
    db_recon_status(&rs);
    CHECK(rs.signer_unsigned == 1);
    CHECK(db_ingest_status(nn, "default", sbuf, sizeof(sbuf)) > 0 && strstr(sbuf, "serving a version the signer has not signed yet") != NULL);
    nhs = p_hold_batch(a[0], &mainc, &e, &bid, &cur, nn, p_sid(ZN), 2, true, hs, hst);
    CHECK(nhs == 0 && rq_collect(&fetchc, rq, 16, 1000) == 0);
    CHECK(zrec(st, rn, &z) && z.serial == 1 && (z.flags & STORE_F_SIGNER_HELD) && (z.flags & STORE_F_SIGNER_UNSIGNED));
    db_recon_status(&rs);
    CHECK(rs.signer_unsigned == 1);                                    /* (said once for the zone) */
    /* the signer signs it: the release clears the mark */
    nhs = p_hold_batch(a[0], &mainc, &e, &bid, &cur, nn, p_sid(ZN), 3, false, hs, hst);
    n = rq_collect_q(&fetchc, rq, 16, 10000, 300);
    CHECK(nhs == 0 && n == 1 && rq_find(rq, n, nn));
    CHECK(zrec(st, rn, &z) && !(z.flags & (STORE_F_SIGNER_HELD | STORE_F_SIGNER_UNSIGNED)));
    if (n == 1) send_zone(f[0], &e, nn, 3, rq[0].id, p_sid(ZN));
    CHECK(wait_rec(st, rn, STORE_STATE_STORED, 3, 3, false, 10000));
    CHECK(zrec(st, rn, &z) && !(z.flags & STORE_F_SIGNER_UNSIGNED));

    /* -- B, L: held in memory (as K), then the version in memory is taken out by force (an image found damaged in MAP mode does that) and a query reads the zone: served as it is, marked */
    CHECK(p_stored_resident(a[0], &mainc, &fetchc, &e, st, &bid, &cur, ZL));
    CHECK(p_image_lost(st, rl));
    nhs = p_hold_batch(a[0], &mainc, &e, &bid, &cur, nl, p_sid(ZL), 2, true, hs, hst);
    CHECK(nhs == 0 && rq_collect(&fetchc, rq, 16, 1000) == 0);
    CHECK(zrec(st, rl, &z) && (z.flags & STORE_F_SIGNER_HELD));
    /* round 3, B1 sibling (PR 453): the detach of dbreg_store_image_lost() frees the element at once when no retire node can be made (the calloc fails), and the log line that follows
     * read z->name from the freed element.  Run under ASan (test_db_store-asan) this is a heap-use-after-free without the copy of the name; without ASan the line reads freed memory silently.
     * The failed callocs are counted: that the sync free was taken is a fact of this run, not an assumption. */
    t_failed_callocs = 0;
    t_fail_calloc = true;
    const int lost_rc = dbreg_store_image_lost(z.zid, p_backed_any);
    t_fail_calloc = false;
    CHECK_MSG(lost_rc == 0 && t_failed_callocs == 1, "the image lost with no retire node: rc %d, %u failed calloc(s) (exactly one: the retire node of the element)", lost_rc, t_failed_callocs);
    wait_retired();
    CHECK(!in_memory(nl));
    CHECK(park_fetch_request(0, "default", nl, KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
    n = rq_collect_q(&fetchc, rq, 16, 10000, 300);
    CHECK(n == 1 && rq_find(rq, n, nl));
    if (n == 1) send_zone(f[0], &e, nl, 2, rq[0].id, p_sid(ZL));
    CHECK(wait_rec(st, rl, STORE_STATE_STORED, 2, 2, false, 10000));
    CHECK(zrec(st, rl, &z) && (z.flags & STORE_F_SIGNER_UNSIGNED) && !(z.flags & STORE_F_SIGNER_HELD));
    db_recon_status(&rs);
    CHECK(rs.signer_unsigned == 2);
    gc_snapshot_wait_idle();
    db_store_batch_end();
    printf("%d checks, %d failed\n", g_checks, g_failed);
    fflush(stdout);
    test_exit(g_failed ? 1 : 0);
}

/* phase 4: a legacy loader (no store protocol) installs three zones with three settings texts; the process ends without a clean stop.  Phase 5: the next start, with the second record of settings.dat made
 * unusable by the test (no room for its id): the file is not cut, the ids of the others are what they were, and a new text gets the next id */
static int run_settings(int phase, const char *dir) {
    printf("[the settings of the zones are kept by id: phase %d]\n", phase);
    char sdir[600], sizefile[700];
    snprintf(sdir, sizeof(sdir), "%s/s", dir);
    snprintf(sizefile, sizeof(sizefile), "%s/settings.size", dir);
    static server_config_t cfg;
    char conf[2048];
    snprintf(conf, sizeof(conf),
             "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; store \"%s\"; store-mode map; "
             "store-threads 2; }; };\n"
             "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n", sdir);
    CHECK(parse_named_conf(conf, &cfg) == 0);
    atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
    rebuild_zone_db_from_config(&cfg, false);
    char msg[400];
    CHECK(db_store_frontend_open(&cfg.database, false, (uid_t)-1, (gid_t)-1, msg, sizeof(msg)) && db_store_dir_fd() >= 0);
    if (phase == 5) db_store_test_set_fail = 2;                         /* (the second record of settings.dat has no room for its id) */
    CHECK(db_store_start(&cfg) && db_store_enabled());
    db_store_test_set_fail = 0;
    struct stat sb;
    char setfile[700];
    snprintf(setfile, sizeof(setfile), "%s/settings.dat", sdir);
    long long size_at_start = stat(setfile, &sb) == 0 ? (long long)sb.st_size : -1;      /* (what the start made of the file, before this run adds a text) */
    int a[2], f[2], cs[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, a) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, f) == 0 && socketpair(AF_UNIX, SOCK_SEQPACKET, 0, cs) == 0);
    int ends[3] = { a[1], f[1], cs[1] };
    for (int i = 0; i < 3; i++) fcntl(ends[i], F_SETFL, fcntl(ends[i], F_GETFL, 0) | O_NONBLOCK);
    park_register_worker(0, -1);
    CHECK(db_ingest_start(a[1], cs[1], f[1]));
    static ch_t mainc, fetchc;
    ch_init(&mainc, a[0], KDB_FROM_BACKEND);
    ch_init_fetch(&fetchc, f[0], KDB_FROM_BACKEND);
    kdb_enc_t e;
    kdb_enc_init(&e);
    kdb_msg_t m;
    kdb_enc_begin(&e, KDB_T_HELLO);
    kdb_enc_u16(&e, 1, KDB_VERSION); kdb_enc_str(&e, 2, "test-loader"); kdb_enc_str(&e, 3, "sqlite3"); kdb_enc_u32(&e, 4, 4242); kdb_enc_u32(&e, 5, KDB_FEAT_IMAGE); kdb_enc_u32(&e, 6, ZONE_IMAGE_VERSION);
    kdb_enc_end(&e);
    ch_send(a[0], &e);
    CHECK(ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_CONFIG);
    CHECK(ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_DEBUG);
    const int first = phase == 4 ? 1 : 4;                               /* the texts of this run: 1..3 in phase 4, a fourth in phase 5 */
    const int count = phase == 4 ? 3 : 1;
    batch_begin(a[0], &e, 1, KDB_BATCH_STARTUP);
    for (int i = first; i < first + count; i++) {
        char zn[32], stext[96];
        snprintf(zn, sizeof(zn), "set%d.test.", i);
        snprintf(stext, sizeof(stext), "allow-transfer { 127.0.0.%d; };", i);
        zone_image_t *simg = zone_img(zn, 1);
        zi_zone_msgs(&e, 0, zn, 700 + i, 1, simg, 0, stext, NULL, 0, 9);
        zone_image_free(simg);
        ch_send(a[0], &e);
    }
    batch_end(a[0], &e, &mainc, 1, (uint32_t)count, 0);
    dbdir_rec_t rec;
    if (phase == 4) {
        for (int i = 1; i <= 3; i++) {
            char zn[32];
            snprintf(zn, sizeof(zn), "set%d.test.", i);
            CHECK(dbdir()->rec_get("default", zn, &rec) && rec.settings == (uint32_t)i);
        }
        CHECK(stat(setfile, &sb) == 0);
        FILE *sf = fopen(sizefile, "w");
        CHECK(sf != NULL);
        if (sf) {
            fprintf(sf, "%lld\n", (long long)sb.st_size);
            fclose(sf);
        }
    } else {
        long long want = -1;
        FILE *sf = fopen(sizefile, "r");
        if (sf) {
            if (fscanf(sf, "%lld", &want) != 1) want = -1;
            fclose(sf);
        }
        CHECK(want > 0 && size_at_start == want);                           /* (not cut) */
        CHECK(dbdir()->settings(1) != NULL && dbdir()->settings(2) == NULL && dbdir()->settings(3) != NULL);      /* (the id that could not be taken is unused, the ones after it are what they were) */
        CHECK(dbdir()->rec_get("default", "set4.test.", &rec) && rec.settings == 4);             /* (the new text gets the next id: 3 was not given to it) */
        CHECK(dbdir()->rec_get("default", "set3.test.", &rec) && rec.settings == 3 && dbdir()->settings(3)->ext.allow_transfer_count == 1);
    }
    db_store_batch_end();
    printf("%d checks, %d failed\n", g_checks, g_failed);
    fflush(stdout);
    test_exit(g_failed ? 1 : 0);
}

/* ---------------------------------------------------------------- S5: the light entry, the statistics of the zones that leave memory, eviction by samples, the attach table, the leftovers */
/* `test_db_store s5 [map|copy]` (its own process: the ingest thread and the store are process wide) */
void stats_collect_totals(zone_db_snapshot_t *snap, karidns_stats_total_t *t);        /* (dns_control.c, unit-test builds) */
extern void (*g_stats_walk_hook)(int attempt);                                         /* (dns_control.c: called after the walk of the zones in memory, before the check of the fold sequence) */
static const char *g_l3_zone;
static void l3_walk_hook(int attempt) {
    if (attempt == 0 && g_l3_zone) (void)dbreg_test_evict("default", g_l3_zone);           /* (a zone leaves memory after the walk has counted it) */
}

/* a sink that asks whether the registry's lock is free at every put and clear (a thread that takes it: it ends at once when the lock is free, and when this thread holds it, it ends after the call returns), and
 * does what the store's sink does */
static _Atomic int g_probe_calls, g_probe_held, g_probe_done;
static void *probe_thread(void *arg) {
    (void)arg;
    (void)dbreg_lookup_entry("default", "probe.test.");
    atomic_store(&g_probe_done, 1);
    return NULL;
}
static void probe_registry_lock(void) {
    atomic_store(&g_probe_done, 0);
    pthread_t t;
    if (pthread_create(&t, NULL, probe_thread, NULL) != 0) return;
    pthread_detach(t);
    bool free_lock = false;
    for (int i = 0; i < 40 && !free_lock; i++) {
        usleep(10000);
        free_lock = atomic_load(&g_probe_done) != 0;
    }
    atomic_fetch_add(&g_probe_calls, 1);
    if (!free_lock) atomic_fetch_add(&g_probe_held, 1);
}
static void probe_put(uint32_t zid, uint32_t tag, uint64_t stamp, const char *text) {
    probe_registry_lock();
    store_t *st = db_store_handle();
    if (st) (void)store_err_put(st, zid, tag, stamp, text);
}
static bool probe_get(uint32_t zid, uint32_t tag, uint64_t stamp, char *out, size_t cap) {
    store_t *st = db_store_handle();
    store_err_t se;
    if (!st || !cap || store_err_get(st, zid, &se) != 0 || se.tag != (tag & 0xFFFFFFu) || se.stamp_gen != stamp) return false;
    snprintf(out, cap, "%s", se.text);
    return true;
}
static void probe_clear(uint32_t zid) {
    probe_registry_lock();
    store_t *st = db_store_handle();
    if (st) (void)store_err_clear(st, zid);
}
static const dbreg_err_sink_t g_probe_sink = { probe_put, probe_get, probe_clear };

static int run_s5(const char *mode) {
    printf("[S5: the light entry, the counters of the zones that leave memory, eviction by samples, the attach table, rejected zones, the four leftovers: %s mode]\n", mode);
    char dir[] = "/tmp/test_db_store_s5.XXXXXX";
    if (!mkdtemp(dir)) { perror("mkdtemp"); return 1; }
    char sdir[600];
    snprintf(sdir, sizeof(sdir), "%s/s", dir);
    static server_config_t cfg;
    char conf[2048];
    snprintf(conf, sizeof(conf),
             "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; store \"%s\"; store-mode %s; store-threads 2; }; };\n"
             "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n", sdir, mode);
    CHECK(parse_named_conf(conf, &cfg) == 0);
    atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
    rebuild_zone_db_from_config(&cfg, false);
    char msg[400];
    CHECK(db_store_frontend_open(&cfg.database, false, (uid_t)-1, (gid_t)-1, msg, sizeof(msg)) && db_store_dir_fd() >= 0);
    CHECK(db_store_start(&cfg) && db_store_enabled() && dbdir() != NULL);
    int a[2], f[2], cs[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, a) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, f) == 0 && socketpair(AF_UNIX, SOCK_SEQPACKET, 0, cs) == 0);
    int ends[3] = { a[1], f[1], cs[1] };
    for (int i = 0; i < 3; i++) fcntl(ends[i], F_SETFL, fcntl(ends[i], F_GETFL, 0) | O_NONBLOCK);
    park_register_worker(0, -1);
    CHECK(db_ingest_start(a[1], cs[1], f[1]));
    static ch_t mainc, fetchc;
    ch_init(&mainc, a[0], KDB_FROM_BACKEND);
    ch_init_fetch(&fetchc, f[0], KDB_FROM_BACKEND);
    kdb_enc_t e;
    kdb_enc_init(&e);
    kdb_msg_t m;
    kdb_enc_begin(&e, KDB_T_HELLO);
    kdb_enc_u16(&e, 1, KDB_VERSION); kdb_enc_str(&e, 2, "test-loader"); kdb_enc_str(&e, 3, "sqlite3"); kdb_enc_u32(&e, 4, 4242); kdb_enc_u32(&e, 5, KDB_FEAT_IMAGE); kdb_enc_u32(&e, 6, ZONE_IMAGE_VERSION);
    kdb_enc_end(&e);
    ch_send(a[0], &e);
    CHECK(ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_CONFIG);
    CHECK(ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_DEBUG);
    memset(&g_wctx, 0, sizeof(g_wctx));
    g_query_bg_fetch = no_bg_fetch;
    g_query_bg_attach = no_bg_fetch;
    store_t *st = db_store_handle();
    CHECK(st != NULL);
    dbreg_cache_test_pause(true);                                          /* (the manager's thread does not run rounds by itself: the test calls them) */

    enum { NZ = 900 };
    static char nm[NZ][24];
    batch_begin(a[0], &e, 1, KDB_BATCH_STARTUP);
    for (int i = 0; i < NZ; i++) {
        snprintf(nm[i], sizeof(nm[i]), "s%04d.test.", i);
        send_zone(a[0], &e, nm[i], 1, 0, 5000 + i);
    }
    batch_end(a[0], &e, &mainc, 1, NZ, 0);
    for (int i = 0; i < 300 && dbdir()->attach_count() < (size_t)NZ; i++) usleep(50000);
    CHECK(dbdir()->attach_count() == (size_t)NZ);

    /* -- 1. the entry of an attached zone is the core alone, in a slot of the pool; the extension is made by what needs it */
    {
        zref_t zr;
        CHECK(zref_of(nm[1], &zr) && zr.entry != NULL);
        zone_db_entry_t *en = zr.entry;
        CHECK(en && en->light && en->pooled && en->block_bytes == 256 && zone_x(en) == NULL);
        zone_entry_pool_stats_t ps;
        zone_entry_pool_stats(&ps);
        CHECK(ps.used >= (uint64_t)NZ && ps.slabs >= 1 && ps.slot_bytes == 256);
        CHECK(sizeof(zone_db_entry_t) <= 224);
        printf("  entry: sizeof(zone_db_entry_t) %zu, slot %llu octets, %llu entries in %llu slab(s) of the pool\n", sizeof(zone_db_entry_t), (unsigned long long)ps.slot_bytes, (unsigned long long)ps.used,
               (unsigned long long)ps.slabs);
    }

    /* -- 2. the counters of a zone are the core's; what is folded when the zone leaves memory is in the totals of the view and in the table of the top zones */
    uint8_t out[1500];
    {
        for (int i = 0; i < 25; i++) CHECK(ask_engine(&g_wctx, &g_cc, nm[1], 6, out) > 12);
        for (int i = 0; i < 3; i++) (void)ask_engine(&g_wctx, &g_cc, "nx.s0001.test.", 1, out);        /* (NXDOMAIN) */
        zref_t zr;
        CHECK(zref_of(nm[1], &zr) && zr.entry);
        CHECK(zr.entry && zone_ctr_get(zr.entry, ZCTR_QUERIES) == 28 && zone_ctr_get(zr.entry, ZCTR_NXDOMAIN) == 3 && zone_ctr_get(zr.entry, ZCTR_NOERROR) == 25);
        uint64_t f0[ZCTR_N], f1[ZCTR_N], z0, z1;
        dbreg_fold_totals(f0, &z0);
        CHECK(f0[ZCTR_QUERIES] == 0 && z0 == 0);
        CHECK(evict_zone(nm[1]));
        dbreg_fold_totals(f1, &z1);
        CHECK(f1[ZCTR_QUERIES] == 28 && f1[ZCTR_NXDOMAIN] == 3 && f1[ZCTR_NOERROR] == 25 && z1 == 1);
        uint64_t fv[ZCTR_N], zv;
        CHECK(dbreg_fold_view_totals("default", fv, &zv) && fv[ZCTR_QUERIES] == 28 && zv == 1);
        CHECK(!dbreg_fold_view_totals("nosuch", fv, &zv) && fv[ZCTR_QUERIES] == 0);
        zone_fold_row_t rows[ZFOLD_TOPK];
        size_t nr = dbreg_fold_topk(rows, ZFOLD_TOPK);
        CHECK(nr == 1 && strcmp(rows[0].zone, nm[1]) == 0 && strcmp(rows[0].view, "default") == 0 && rows[0].c[ZCTR_QUERIES] == 28 && rows[0].detaches == 1);
        karidns_stats_total_t tot;
        rcu_aux_read_lock();
        zone_db_snapshot_t *sn = acquire_zone_snapshot();
        stats_collect_totals(sn, &tot);
        rcu_aux_read_unlock();
        CHECK(tot.queries_total == 28 && tot.responses_nxdomain == 3 && tot.responses_noerror == 25);       /* (the totals do not go back when the zone leaves memory: the alerts look at their change) */
        /* a zone with no queries leaves no row, and the zone that comes back counts from zero (its row is not listed while it is in memory) */
        CHECK(evict_zone(nm[2]));
        nr = dbreg_fold_topk(rows, ZFOLD_TOPK);
        CHECK(nr == 1);
        db_store_attach_zone("default", nm[1]);
        CHECK(zref_of(nm[1], &zr) && zr.entry && zone_ctr_get(zr.entry, ZCTR_QUERIES) == 0);
        nr = dbreg_fold_topk(rows, ZFOLD_TOPK);
        CHECK(nr == 0);
        for (int i = 0; i < 4; i++) (void)ask_engine(&g_wctx, &g_cc, nm[1], 6, out);
        CHECK(evict_zone(nm[1]));
        nr = dbreg_fold_topk(rows, ZFOLD_TOPK);
        CHECK(nr == 1 && rows[0].c[ZCTR_QUERIES] == 32 && rows[0].detaches == 2);                    /* (the stays are added) */
        dbreg_fold_totals(f1, &z1);
        CHECK(f1[ZCTR_QUERIES] == 32 && z1 == 3);
        /* the zone is deleted from the database: the row goes, the totals stay */
        db_store_attach_zone("default", nm[2]);
        db_store_attach_zone("default", nm[1]);
        CHECK(in_memory(nm[1]) && in_memory(nm[2]));
    }

    /* -- 2b. (L3) a zone that is taken out of memory while the totals are collected is counted once: the walk of the attach table has no lock, and the zone can be seen in the table after the folded totals were
     *    read (it was added again: the totals were doubled for it, and went back at the next call) */
    {
        zref_t zr;
        db_store_attach_zone("default", nm[3]);
        CHECK(zref_of(nm[3], &zr) && zr.entry);
        for (int i = 0; i < 12; i++) CHECK(ask_engine(&g_wctx, &g_cc, nm[3], 6, out) > 12);
        karidns_stats_total_t t0, t1;
        rcu_aux_read_lock();
        zone_db_snapshot_t *sn = acquire_zone_snapshot();
        stats_collect_totals(sn, &t0);
        CHECK(t0.queries_total >= 12);
        g_l3_zone = nm[3];
        g_stats_walk_hook = l3_walk_hook;
        stats_collect_totals(sn, &t1);                                                              /* (the hook takes the zone out after the walk) */
        g_stats_walk_hook = NULL;
        g_l3_zone = NULL;
        rcu_aux_read_unlock();
        CHECK(!in_memory(nm[3]));
        CHECK(t1.queries_total == t0.queries_total && t1.responses_noerror == t0.responses_noerror);                       /* (before: the zone's queries were in the walk and in the folded totals) */
        rcu_aux_read_lock();
        sn = acquire_zone_snapshot();
        stats_collect_totals(sn, &t1);
        rcu_aux_read_unlock();
        CHECK(t1.queries_total == t0.queries_total);
        wait_retired();
    }

    /* -- 2c. (CI flake row 163) a query that found the entry before the zone left memory and counts itself after that (a worker that lost its CPU in between) is in the totals when the grace period is
     *    over: the zone is taken out, gets a new entry, is deleted */
    for (int way = 0; way < 3; way++) {
        const char *const zn = nm[4 + way];
        zref_t zr;
        uint64_t f0[ZCTR_N], f1[ZCTR_N], z0, z1;
        if (!in_memory(zn)) db_store_attach_zone("default", zn);
        rcu_aux_read_lock();                                                                        /* (the read section of the worker) */
        CHECK(zref_of(zn, &zr) && zr.entry);
        zone_db_entry_t *late = zr.entry;
        for (int i = 0; i < 5; i++) CHECK(ask_engine(&g_wctx, &g_cc, zn, 6, out) > 12);
        dbreg_fold_totals(f0, &z0);
        if (way == 0) {
            CHECK(dbreg_test_evict("default", zn));
        } else if (way == 1) {
            dbdir_rec_t rr;
            bool shd = false;
            CHECK(dbdir()->rec_get("default", zn, &rr) && rr.state == STORE_STATE_STORED);
            zone_db_entry_t *ne = entry_from_store(st, zn, rr.serial);
            CHECK(ne != NULL && ne != late && dbreg_commit("default", zn, ne, true, rr.source_id, rr.serial, rr.digest, &shd) == 0);      /* (a new entry) */
        } else {
            CHECK(dbreg_delete("default", zn, 0) == 1);
        }
        dbreg_fold_totals(f1, &z1);
        CHECK_MSG(f1[ZCTR_QUERIES] == f0[ZCTR_QUERIES] + 5 && z1 == z0 + 1, "way %d: folded %llu -> %llu queries, %llu -> %llu zones", way, (unsigned long long)f0[ZCTR_QUERIES],
                  (unsigned long long)f1[ZCTR_QUERIES], (unsigned long long)z0, (unsigned long long)z1);
        zone_ctr_inc(late, ZCTR_QUERIES);                                                           /* (what the engine does after the lookup: dns_query_engine.c) */
        zone_ctr_inc(late, ZCTR_DO);
        zone_ctr_inc(late, ZCTR_NOERROR);
        rcu_aux_read_unlock();
        wait_retired();
        for (int i = 0; i < 2000; i++) {                                                            /* (the retire stack may be in the hands of the ingest thread) */
            zone_retire_process(true);
            dbreg_fold_totals(f1, &z1);
            if (f1[ZCTR_QUERIES] != f0[ZCTR_QUERIES] + 5) break;
            usleep(1000);
        }
        CHECK_MSG(f1[ZCTR_QUERIES] == f0[ZCTR_QUERIES] + 6 && f1[ZCTR_DO] == f0[ZCTR_DO] + 1 && f1[ZCTR_NOERROR] == f0[ZCTR_NOERROR] + 6 && z1 == z0 + 1,
                  "way %d: the query that counted late: folded %llu -> %llu queries (want +6), DO +%llu (want 1), NOERROR +%llu (want 6), zones +%llu (want 1)", way,
                  (unsigned long long)f0[ZCTR_QUERIES], (unsigned long long)f1[ZCTR_QUERIES], (unsigned long long)(f1[ZCTR_DO] - f0[ZCTR_DO]),
                  (unsigned long long)(f1[ZCTR_NOERROR] - f0[ZCTR_NOERROR]), (unsigned long long)(z1 - z0));
        if (way == 0) {
            zone_fold_row_t rows[ZFOLD_TOPK];
            const size_t nr = dbreg_fold_topk(rows, ZFOLD_TOPK);
            size_t at = nr;
            for (size_t i = 0; i < nr; i++)
                if (strcmp(rows[i].zone, zn) == 0) at = i;
            CHECK(at < nr && rows[at].c[ZCTR_QUERIES] == 6 && rows[at].detaches == 1);              /* (the row of the zone has it too) */
        }
    }

    /* -- 3. eviction by samples: the registry is not walked; the cold zones go, the hot zone and the pinned zone stay; the attach table gets smaller after a mass detach */
    {
        zref_t zr;
        for (int i = 0; i < 60; i++) (void)ask_engine(&g_wctx, &g_cc, nm[100], 6, out);              /* (the hot zone) */
        CHECK(zref_of(nm[200], &zr) && zr.el);
        dbreg_test_pin("default", nm[200], true);                                                   /* (the pinned zone: counted in the pinned total like a zone whose settings pin it) */
        atomic_store(&db_store_test_no_tables_charge, true);                                        /* (the limit below is the zones': not less the store's tables, which change with the writes and a checkpoint) */
        dbreg_cache_set_fixed(0);
        usleep(300000);                                                                             /* (older than the minimum residency) */
        usleep(1200000);                                                                            /* (a pass of the ticker that read the flag before it was set has ended: it ticks every second) */
        dbreg_cache_set_fixed(0);
        const uint64_t res0 = resident_bytes();
        const uint64_t cap0 = dbdir()->counters(5);
        CHECK(res0 > 0 && cap0 >= 1024);
        dbreg_cache_stats_t cs0, cs1;
        dbreg_cache_stats(&cs0);
        dbreg_cache_set_limit(res0 * 55 / 100);                                                    /* (the manager stays paused: the rounds below are the only ones, CI flakes row 79) */
        dbreg_cache_stats_t csm;
        memset(&csm, 0, sizeof(csm));
        uint32_t taken = 0, first = 0;
        bool waiter = true;
        dbreg_test_reg_waiter(1);                                                                   /* (0.7 attach-align: an attach waits for the lock: the first round lets it go between its slices of 64) */
        for (int round = 0; round < 400 && dbdir()->attach_count() > (size_t)NZ / 2; round++) {
            const uint32_t got = dbreg_cache_round();
            taken += got;
            if (round == 0) {
                first = got;
                dbreg_test_reg_waiter(-1);
                waiter = false;
                dbreg_cache_stats(&csm);
            }
            usleep(20000);
        }
        if (waiter) dbreg_test_reg_waiter(-1);
        atomic_store(&db_store_test_no_tables_charge, false);
        dbreg_cache_set_limit(0);
        wait_retired();
        dbreg_cache_stats(&cs1);
        const size_t left = dbdir()->attach_count();
        printf("  samples: %u zones taken out by the manager, %zu of %d left, resident %llu -> %llu\n", taken, left, NZ, (unsigned long long)res0, (unsigned long long)resident_bytes());
        CHECK(taken >= 100 && left <= (size_t)NZ * 6 / 10 && left >= 20);
        CHECK(resident_bytes() < res0);
        CHECK(cs1.evictions >= cs0.evictions + taken && cs1.sampled >= cs0.sampled + taken);         /* (every one of them was found by a sample) */
        printf("  first round: %u zones taken out, %llu lock yields\n", first, (unsigned long long)(cs1.evict_yields - cs0.evict_yields));
        CHECK(first > 64 && cs1.evict_yields >= cs0.evict_yields + 1);              /* (one yield after every slice of 64 samples that had more to take: the round of 2048 no longer holds the lock throughout) */
        CHECK(cs1.evict_yields == csm.evict_yields);                                              /* (the later rounds: nobody waited, the lock was kept) */
        CHECK(in_memory(nm[100]));                                                                   /* (the hot zone: its priority is the highest of all) */
        CHECK(in_memory(nm[200]));                                                                   /* (the pinned zone) */
        CHECK(cs1.pinned_bytes > 0);                                                                 /* (counted when the zone was registered, not by a walk) */
        /* what is still attached is found, and what is not is answered from the store */
        CHECK(stored_only(nm[2]) || in_memory(nm[2]));
        dbreg_test_pin("default", nm[200], false);
        /* the attach table is smaller after a mass detach */
        const uint64_t grows = dbdir()->counters(6);
        (void)grows;
        const uint64_t cap1 = dbdir()->counters(5);
        for (int i = 0; i < NZ; i++)
            if (in_memory(nm[i])) (void)dbreg_test_evict("default", nm[i]);
        wait_retired();
        CHECK(dbdir()->attach_count() == 0);
        const uint64_t cap2 = dbdir()->counters(5);
        printf("  attach table: %llu slots with %d zones, %llu slots with none (%llu shrinks)\n", (unsigned long long)cap1, NZ, (unsigned long long)cap2, (unsigned long long)dbdir()->counters(7));
        CHECK(cap1 > 1024 && cap2 == 1024 && dbdir()->counters(7) >= 1);
    }

    /* -- 4. a rejected zone has no element: its text is in the ring, its record says so */
    {
        size_t nel0, rb0, ib0, nel1, rb1, ib1;
        CHECK(stored_only(nm[10]));
        dbreg_dir_bytes(&nel0, &rb0, &ib0);
        CHECK(dbreg_reject_ex("default", nm[10], 5010, "the body was refused: boom", true));
        dbreg_dir_bytes(&nel1, &rb1, &ib1);
        CHECK(nel1 == nel0);                                                                         /* (no registry element for the text) */
        dbdir_rec_t rec;
        CHECK(dbdir()->rec_get("default", nm[10], &rec) && (rec.flags & STORE_F_REJECTED_NEW));
        dbreg_info_t info[2];
        CHECK(dbreg_find_info("default", nm[10], info, 2) == 1 && info[0].last_result == DBREG_REJECTED && strcmp(info[0].error, "the body was refused: boom") == 0 && !info[0].has_entry);
        size_t total, rejected, shc, shk;
        dbreg_counts2(&total, &rejected, &shc, &shk);
        CHECK(rejected >= 1);
        char st_text[2000];
        size_t stl = db_ingest_status("s0010.test.", "default", st_text, sizeof(st_text));
        CHECK(stl > 0 && strstr(st_text, "status rejected") && strstr(st_text, "last error: the body was refused: boom"));
        /* the same, not marking the record (the stamp the body was asked for is not the record's any more): the record is not marked, and no text is kept for a version that the record does not have (L1) */
        CHECK(stored_only(nm[11]));
        CHECK(dbreg_reject_ex("default", nm[11], 5011, "refused", false));
        CHECK(dbdir()->rec_get("default", nm[11], &rec) && !(rec.flags & STORE_F_REJECTED_NEW));
        CHECK(!dbreg_err_get("default", nm[11], rec.zid, st_text, sizeof(st_text)));
        dbreg_err_note("default", nm[11], rec.zid, "refused");                                         /* (a text of the zone: the attach that follows forgets it) */
        CHECK(dbreg_err_get("default", nm[11], rec.zid, st_text, sizeof(st_text)) && strcmp(st_text, "refused") == 0);
        /* an attach that registers a version forgets the text */
        db_store_attach_zone("default", nm[11]);
        CHECK(in_memory(nm[11]) && !dbreg_err_get("default", nm[11], rec.zid, st_text, sizeof(st_text)));
        CHECK(dbreg_find_info("default", nm[11], info, 2) == 1 && info[0].last_result == DBREG_APPLIED && info[0].error[0] == '\0');
        dbreg_err_note("default", nm[10], rec.zid, NULL);
        /* (L1) a text is for a zone and for a version: the file ring keeps the tag of the zone's name and the stamp of the record with it, and answers for those only; the delete of the zone forgets it in both rings */
        {
            dbdir_rec_t r12, r13;
            char tx[300];
            store_err_t se;
            CHECK(stored_only(nm[12]) && stored_only(nm[13]));
            CHECK(dbdir()->rec_get("default", nm[12], &r12) && dbdir()->rec_get("default", nm[13], &r13));
            CHECK(store_set_stamp(st, r12.zid, 9, 90, 0, 0) == 0);
            CHECK(dbreg_reject_ex("default", nm[12], r12.source_id, "refused: stamped", true));
            CHECK(store_err_get(st, r12.zid, &se) == 0 && se.stamp_gen != 0 && strcmp(se.text, "refused: stamped") == 0);
            const uint64_t key = se.stamp_gen;
            CHECK(dbreg_err_forget("default", nm[12]));                                                                     /* (the ring in memory is empty: the file answers) */
            CHECK(dbreg_err_get_locked("default", nm[12], r12.zid, tx, sizeof(tx)) && strcmp(tx, "refused: stamped") == 0);
            CHECK(!dbreg_err_get_st("default", "another.test.", r12.zid, key, tx, sizeof(tx)));                             /* (the id of another zone now: the tag of the name does not match; before: its text was shown) */
            CHECK(!dbreg_err_get_st("default", nm[12], r12.zid, key + 1, tx, sizeof(tx)));                                    /* (another version) */
            CHECK(store_set_stamp(st, r12.zid, 10, 100, 0, 0) == 0);                                                          /* (the database has another version: the text is of the one before) */
            CHECK(!dbreg_err_get_locked("default", nm[12], r12.zid, tx, sizeof(tx)));
            CHECK(store_set_stamp(st, r12.zid, 9, 90, 0, 0) == 0);
            CHECK(dbreg_err_get_locked("default", nm[12], r12.zid, tx, sizeof(tx)) && strcmp(tx, "refused: stamped") == 0);
            dbreg_err_note_st("default", nm[12], r12.zid, key, "refused: stamped");                                          /* (both rings have it) */
            CHECK(dbreg_err_get_st("default", nm[12], r12.zid, key, tx, sizeof(tx)));
            CHECK(dbreg_delete("default", nm[12], r12.source_id) == 1);
            CHECK(!dbreg_err_get_st("default", nm[12], r12.zid, key, tx, sizeof(tx)));                                        /* (before: the text stayed, and showed under the zone that got the id) */
            CHECK(store_err_get(st, r12.zid, &se) == -ENOENT);
            /* (M1) the sink's put and clear are called with no lock of the registry held: the registry's lock is free in them (before: the commit forgot the text inside the lock) */
            atomic_store(&g_probe_calls, 0);
            atomic_store(&g_probe_held, 0);
            dbreg_err_set_sink(&g_probe_sink);
            dbreg_err_note_st("default", nm[13], r13.zid, 0, "text 13");
            CHECK(atomic_load(&g_probe_calls) == 1 && atomic_load(&g_probe_held) == 0);
            CHECK(store_err_get(st, r13.zid, &se) == 0);
            db_store_attach_zone("default", nm[13]);                                                                           /* (registers a version: the text is forgotten) */
            CHECK(in_memory(nm[13]));
            CHECK(atomic_load(&g_probe_calls) == 2 && atomic_load(&g_probe_held) == 0);
            CHECK(store_err_get(st, r13.zid, &se) == -ENOENT);
            CHECK(dbdir()->rec_get("default", nm[13], &r13) && dbreg_err_get_st("default", nm[13], r13.zid, 0, tx, sizeof(tx)) == false);
        }
        /* (L2) the pinned total counts a zone that a dynamic UPDATE or a rollback changed (it stays in memory until the database replaces it) with the bytes it has now, and follows it when it grows */
        {
            zref_t zr;
            db_store_attach_zone("default", nm[30]);
            CHECK(zref_of(nm[30], &zr) && zr.entry && !(zr.el->flags & ZDIR_F_PIN));
            zone_db_entry_t *en = zr.entry;
            const zone_version_t *cv = en ? atomic_load(&en->rcu.active) : NULL;
            const uint64_t zbytes = cv ? (cv->counted ? cv->bytes : 0) + atomic_load(&en->fixed_charged) : 0;
            CHECK(zbytes > 0);
            dbreg_cache_stats_t p0, p1, p2, p3;
            dbreg_cache_stats(&p0);
            atomic_store(&en->updated, true);                                                                                /* (what an UPDATE leaves) */
            dbreg_pin_changed(en);
            dbreg_cache_stats(&p1);
            CHECK(p1.pinned_bytes == p0.pinned_bytes + zbytes);
            atomic_fetch_add(&en->fixed_charged, 1000);                                                                      /* (the zone grew by 1000 bytes) */
            dbreg_pin_changed(en);
            dbreg_cache_stats(&p2);
            CHECK(p2.pinned_bytes == p0.pinned_bytes + zbytes + 1000);
            atomic_fetch_sub(&en->fixed_charged, 1000);
            atomic_store(&en->updated, false);                                                                               /* (the database's version replaced it) */
            dbreg_pin_changed(en);
            dbreg_cache_stats(&p3);
            CHECK(p3.pinned_bytes == p0.pinned_bytes);
            CHECK(dbreg_test_evict("default", nm[30]));                                                                      /* (and a zone that left memory is not counted) */
            wait_retired();
        }
    }

    /* -- 5. leftovers.  (c) a zone that the ingest marked busy and does not commit is not busy for ever; (d) an element of the attach table without its entry is "not in memory", not "no zone" */
    {
        zref_t zr;
        db_store_attach_zone("default", nm[20]);
        CHECK(zref_of(nm[20], &zr) && zr.el && zr.entry);
        zone_db_entry_t *be = dbreg_lookup_entry_busy("default", nm[20]);
        if (be) xfr_entry_release(be);                                                              /* (the install's reference: here the mark alone keeps the zone in memory) */
        CHECK(be != NULL && (zr.el->flags & ZDIR_F_BUSY));
        CHECK(!dbreg_test_evict("default", nm[20]));                                                 /* (busy: not taken out) */
        dbreg_busy_clear("default", nm[20]);
        CHECK(!(zr.el->flags & ZDIR_F_BUSY));
        /* (d) */
        zone_db_entry_t *keep = zr.entry;
        atomic_store(&zr.el->entry, NULL);
        zref_t z2;
        CHECK(zref_of(nm[20], &z2));
        CHECK(z2.el == zr.el && z2.entry == NULL && z2.zid == zr.el->zid && zref_present(&z2) && !z2.busy);        /* (before: the lookup said "no such zone" and nothing waited) */
        rcu_aux_read_lock();
        zone_db_snapshot_t *sn = acquire_zone_snapshot();
        zref_t z3;
        zref_clear(&z3);
        zone_db_entry_t *fe2 = find_zone_for_query_zref(snapshot_find_view(sn, "default"), "www.s0020.test.", 1, &z3);
        rcu_aux_read_unlock();
        CHECK(fe2 == NULL && zref_present(&z3) && z3.el == zr.el);
        atomic_store(&zr.el->entry, keep);
        CHECK(in_memory(nm[20]));
        /* (a) a version the store cannot take: the zone is pinned in memory and stays pinned (zdir_elem_sync() of the same commit made the flags again) */
        zone_db_entry_t *ae = zr.entry;
        CHECK(ae != NULL);
        dbdir_rec_t rec;
        CHECK(dbdir()->rec_get("default", nm[20], &rec));
        g_fx_zid = STORE_NONE;                                                                       /* (the store passes no zone id for a put) */
        g_fx_op = "put";
        g_fx_err = -ENOSPC;
        store_test_write_fault = fx_fault;
        batch_begin(a[0], &e, 2, KDB_BATCH_DIFF);
        send_zone(a[0], &e, nm[20], 2, 0, 5020);
        batch_end(a[0], &e, &mainc, 2, 1, 0);
        CHECK(zref_of(nm[20], &z2) && z2.entry && z2.el == zr.el && zdir_serial(z2.el) == 2);
        CHECK((zr.el->flags & ZDIR_F_PIN) != 0);                                                     /* (before: the sync of the same commit cleared it) */
        CHECK(!dbreg_test_evict("default", nm[20]));                                                 /* (pinned: it is the only copy of the new version) */
        g_fx_op = NULL;                                                                              /* (not before: the write is made again by itself, and the pin goes with it) */
        batch_begin(a[0], &e, 3, KDB_BATCH_DIFF);                                                   /* the store takes the next version: no pin is needed any more */
        send_zone(a[0], &e, nm[20], 3, 0, 5020);
        batch_end(a[0], &e, &mainc, 3, 1, 0);
        CHECK(zref_of(nm[20], &z2) && z2.el && zdir_serial(z2.el) == 3 && !(z2.el->flags & ZDIR_F_PIN));
        store_test_write_fault = NULL;
    }
    gc_snapshot_wait_idle();
    printf("%d checks, %d failed\n", g_checks, g_failed);
    char rm[700];
    snprintf(rm, sizeof(rm), "rm -rf %s", dir);
    (void)!system(rm);
    fflush(stdout);
    test_exit(g_failed ? 1 : 0);
}

/* ---------------------------------------------------------------- phase 7: the lookup with the body of the zone (0.7, FETCH_REQ mode 3, KDB_FEAT_LOOKUP_BODY) */
static void lk_found(int fd, kdb_enc_t *e, uint64_t rid, int64_t sid, const char *zone, uint64_t gen, uint64_t at) {
    kdb_enc_begin(e, KDB_T_LOOKUP_RESULT);
    kdb_enc_u64(e, 1, rid); kdb_enc_u16(e, 2, 0); kdb_enc_u8(e, 3, 1);
    kdb_enc_i64(e, 4, sid); kdb_enc_name(e, 5, zone); kdb_enc_u8(e, 6, KDB_ZK_PRIMARY); kdb_enc_u64(e, 7, gen); kdb_enc_u64(e, 8, at); kdb_enc_u8(e, 9, KDB_EF_STAMPED);
    kdb_enc_end(e);
    ch_send(fd, e);
}
static void lk_none(int fd, kdb_enc_t *e, uint64_t rid) {
    kdb_enc_begin(e, KDB_T_LOOKUP_RESULT);
    kdb_enc_u64(e, 1, rid); kdb_enc_u16(e, 2, 0); kdb_enc_u8(e, 3, 0);
    kdb_enc_end(e);
    ch_send(fd, e);
}
/* the next request on the fetch stream must be the lookup of `name` with the body (mode 3): its id (0 when it is not) */
static uint64_t lk_next(ch_t *c, const char *name) {
    kdb_msg_t m;
    if (!ch_next(c, &m, ANSWER_WAIT_MS) || m.type != KDB_T_FETCH_REQ || m.u.fetch_req.mode != KDB_FETCH_LOOKUP_FULL || strcmp(m.u.fetch_req.name, name) != 0 || m.u.fetch_req.source_id != 0 || m.u.fetch_req.has_range) {
        CHECK_MSG(false, "the request of the lookup of %s", name);
        return 0;
    }
    return m.u.fetch_req.request_id;
}
/* what the supervisor does after a restart of the loader: one message on the control socket, the Backend's end of the stream and of the fetch stream as SCM_RIGHTS descriptors */
static void hand_over(int ctrl, int main_fd, int fetch_fd) {
    int fds[2] = { main_fd, fetch_fd };
    for (int i = 0; i < 2; i++) fcntl(fds[i], F_SETFL, fcntl(fds[i], F_GETFL, 0) | O_NONBLOCK);
    char byte = 'F';
    struct iovec iov = { &byte, 1 };
    union { struct cmsghdr h; char b[CMSG_SPACE(sizeof(int) * 2)]; } u;
    memset(&u, 0, sizeof(u));
    struct msghdr mh;
    memset(&mh, 0, sizeof(mh));
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    mh.msg_control = u.b;
    mh.msg_controllen = CMSG_SPACE(sizeof(int) * 2);
    struct cmsghdr *ch = CMSG_FIRSTHDR(&mh);
    ch->cmsg_level = SOL_SOCKET;
    ch->cmsg_type = SCM_RIGHTS;
    ch->cmsg_len = CMSG_LEN(sizeof(int) * 2);
    memcpy(CMSG_DATA(ch), fds, sizeof(int) * 2);
    CHECK(sendmsg(ctrl, &mh, 0) == 1);
    for (int i = 0; i < 2; i++) close(fds[i]);
}

/* a figure of the status text of the ingest thread (dbstatus): the field `name` of the line `line` */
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

/* the configuration with the settings `dbextra` made active (store settings of this phase and the views as at its start), and waited for until the manager's thread has taken the rate and the limit in force */
static char g_lk_sdir[600];
static void lk_cfg(const char *dbextra, unsigned rate, uint64_t memory_limit) {
    static server_config_t pool[8];
    static int used;
    char conf[2048];
    snprintf(conf, sizeof(conf),
             "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; store \"%s\"; store-mode map; "
             "store-threads 2; fetch-concurrency 8; park-timeout 1000; %s }; };\n"
             "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n", g_lk_sdir, dbextra);
    server_config_t *c = &pool[used++ % 8];
    CHECK(parse_named_conf(conf, c) == 0);
    if (memory_limit) c->database.memory_limit = memory_limit;
    if (!c->database.memory_limit) c->database.memory_limit_unlimited = true;        /* (0.7: what an unset memory-limit meant when these cases were written; with the store it is the default from the RAM now) */
    atomic_store_explicit(&g_config_db.active, c, memory_order_release);
    for (int i = 0; i < 300 && !(st_field("fetch", "rate") == rate && dbreg_cache_limit() == c->database.memory_limit); i++) usleep(20000);
    usleep(150000);
    CHECK(st_field("fetch", "rate") == rate && dbreg_cache_limit() == c->database.memory_limit);
}

/* the next request on the fetch stream, whatever its mode: it must be a lookup of `name` (mode 2 or 3) */
static uint64_t lk_next_mode(ch_t *c, const char *name, int mode) {
    kdb_msg_t m;
    if (!ch_next(c, &m, ANSWER_WAIT_MS) || m.type != KDB_T_FETCH_REQ || m.u.fetch_req.mode != mode || strcmp(m.u.fetch_req.name, name) != 0) {
        CHECK_MSG(false, "the request of the lookup of %s in mode %d", name, mode);
        return 0;
    }
    return m.u.fetch_req.request_id;
}

static bool lk_asked(const char *name) { return park_fetch_request(0, "default", name, KDB_FETCH_PRIO_QUERY, KDB_FETCH_LOOKUP); }

static int run_lookup_body(const char *dir) {
    printf("[the lookup with the body of the zone: phase 7]\n");
    char sdir[600];
    snprintf(sdir, sizeof(sdir), "%s/s", dir);
    snprintf(g_lk_sdir, sizeof(g_lk_sdir), "%s", sdir);
    static server_config_t cfg;
    char conf[2048];
    snprintf(conf, sizeof(conf),
             "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; store \"%s\"; store-mode map; "
             "store-threads 2; fetch-concurrency 8; park-timeout 1000; }; };\n"
             "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n", sdir);
    CHECK(parse_named_conf(conf, &cfg) == 0);
    atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
    rebuild_zone_db_from_config(&cfg, false);
    char msg[400];
    CHECK(db_store_frontend_open(&cfg.database, false, (uid_t)-1, (gid_t)-1, msg, sizeof(msg)) && db_store_dir_fd() >= 0);
    CHECK(db_store_start(&cfg) && db_store_enabled());
    store_t *st = db_store_handle();
    CHECK(st != NULL);
    int a[2], f[2], cs[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, a) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, f) == 0 && socketpair(AF_UNIX, SOCK_SEQPACKET, 0, cs) == 0);
    int ends[3] = { a[1], f[1], cs[1] };
    for (int i = 0; i < 3; i++) fcntl(ends[i], F_SETFL, fcntl(ends[i], F_GETFL, 0) | O_NONBLOCK);
    park_register_worker(0, -1);
    CHECK(db_ingest_start(a[1], cs[1], f[1]));
    static ch_t mainc, fetchc;
    ch_init(&mainc, a[0], KDB_FROM_BACKEND);
    ch_init_fetch(&fetchc, f[0], KDB_FROM_BACKEND);
    kdb_enc_t e;
    kdb_enc_init(&e);
    kdb_msg_t m;
    park_key_t k;
    memset(&g_wctx, 0, sizeof(g_wctx));
    g_query_bg_fetch = no_bg_fetch;
    g_query_bg_attach = no_bg_fetch;

    /* -- 0. before the loader's HELLO (the first second of a start: the list of the zones is unknown, the loader not up yet): a query for a name that no zone covers waits for the loader that is
     *       expected, it is not REFUSED; its lookup is made once the HELLO says the loader looks names up */
    CHECK(db_ingest_lookup_wanted() && !db_ingest_lookup_ready());
    drain_wakes();
    CHECK(lk_asked("www.early.test."));
    CHECK(!wake_for("www.early.test.", &k, 300) && lk_stats().refused == 0 && lk_stats().pending == 1);

    kdb_enc_begin(&e, KDB_T_HELLO);
    kdb_enc_u16(&e, 1, KDB_VERSION); kdb_enc_str(&e, 2, "test-loader"); kdb_enc_str(&e, 3, "sqlite3"); kdb_enc_u32(&e, 4, 4242); kdb_enc_u32(&e, 5, KDB_FEAT_STORE | KDB_FEAT_LOOKUP | KDB_FEAT_LOOKUP_BODY | KDB_FEAT_IMAGE | KDB_FEAT_FGP); kdb_enc_u32(&e, 6, ZONE_IMAGE_VERSION);
    kdb_enc_end(&e);
    ch_send(a[0], &e);
    CHECK(ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_CONFIG && m.u.config.store_proto);
    CHECK(ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_DEBUG);
    CHECK(db_ingest_lookup_ready());
    {
        const uint64_t r0 = lk_next(&fetchc, "www.early.test.");                          /* (the request that waited for the HELLO) */
        CHECK(r0 != 0);
        lk_none(f[0], &e, r0);
        CHECK(wake_for("www.early.test.", &k, 5000) && !k.failed && places_are(0, 2000) && lk_stats().none == 1 && lk_stats().refused == 0 && lk_stats().pending == 0);
    }
    usleep(300000);                                                                        /* (the manager's thread has taken fetch-concurrency 8 and park-timeout 1000 ms) */
    CHECK(!ch_next(&fetchc, &m, 200));
    const int vid = store_view_id(st, "default");
    CHECK(vid >= 0 && db_store_view_pending(vid));                                         /* (no pass has listed the zones: the lookups are what finds them) */
    uint32_t sr;
    int64_t sid;

    /* -- 1. the happy path: the answer names the zone, the body follows with the same request id.  The zone is answerable after one request: no second FETCH_REQ is made, the queries that wait for the name
     *       are woken when the body is installed (not at the answer), the place is held until then */
    drain_wakes();
    CHECK(lk_asked("www.late.test."));
    uint64_t rid = lk_next(&fetchc, "www.late.test.");
    CHECK(rid != 0 && places_are(1, 2000));
    lk_found(f[0], &e, rid, 777000, "late.test.", 5, 6);
    {
        store_zone_t lz;
        bool known = false;
        for (int t = 0; t < 500 && !known; t++) { known = zrec(st, "late.test", &lz) && lz.state == STORE_STATE_KNOWN; if (!known) usleep(10000); }
        CHECK(known && lz.source_id == 777000 && lz.stamp_gen == 5 && lz.stamp_time == 6);
    }
    CHECK(!wake_for("www.late.test.", &k, 200) && park_places_used() == 1 && lk_stats().in_flight == 1 && lk_stats().found == 1);       /* (the body has not come: the queries wait) */
    send_zone(f[0], &e, "late.test.", 3, rid, 777000);
    CHECK(wake_for("www.late.test.", &k, 5000) && !k.failed && !k.retry);
    CHECK(in_memory("late.test.") && dbreg_zone_version("default", "late.test.", &sid, &sr) && sid == 777000 && sr == 3);
    CHECK(lk_are(0, 0, -1, 2000) && lk_stats().body_inline == 1 && lk_stats().bad_body == 0);
    {
        store_zone_t lz;
        CHECK(zrec(st, "late.test", &lz) && lz.state == STORE_STATE_STORED && lz.stamp_gen == 5 && lz.stamp_time == 6);      /* (installed under the stamp the answer made) */
    }
    CHECK(!ch_next(&fetchc, &m, 300));                                                        /* (one round trip: no request for the zone followed) */

    /* -- 2. a name whose zone is known meanwhile is not asked for (another name of the zone found it): the queries are woken */
    drain_wakes();
    CHECK(lk_asked("mail.late.test."));
    CHECK(wake_for("mail.late.test.", &k, 5000) && !k.failed && !ch_next(&fetchc, &m, 200) && places_are(0, 1000) && lk_stats().covered == 1);

    /* -- 3. no zone: the place is free the moment the answer is here, and the queries are woken (the normal answer is REFUSED) */
    drain_wakes();
    CHECK(lk_asked("www.nothing.test."));
    rid = lk_next(&fetchc, "www.nothing.test.");
    CHECK(places_are(1, 2000));
    lk_none(f[0], &e, rid);
    CHECK(wake_for("www.nothing.test.", &k, 5000) && !k.failed && park_places_used() == 0 && lk_stats().none == 2);            /* (and the one of step 0) */

    /* -- 4. a loader that cannot be believed (the stream is hostile input).  Nothing it says is installed unless the answer announced it; the request goes on until the right body or the time is up. */
    {
        /* a body with no answer before it */
        const uint64_t bad0 = lk_stats().bad_body;
        drain_wakes();
        CHECK(lk_asked("w.body0.test."));
        rid = lk_next(&fetchc, "w.body0.test.");
        send_zone(f[0], &e, "body0.test.", 3, rid, 880000);
        for (int t = 0; t < 200 && lk_stats().bad_body == bad0; t++) usleep(5000);
        CHECK(lk_stats().bad_body == bad0 + 1 && !in_memory("body0.test.") && park_places_used() == 1);
        lk_none(f[0], &e, rid);
        CHECK(wake_for("w.body0.test.", &k, 5000) && places_are(0, 2000));
        /* a body for another zone than the answer named, and one for the zone with another source id: thrown away, the request waits for the right one */
        for (int kase = 0; kase < 2; kase++) {
            const char *qn = kase ? "w.body2.test." : "w.body1.test.", *zn = kase ? "body2.test." : "body1.test.";
            const int64_t zs = kase ? 880002 : 880001;
            const uint64_t b1 = lk_stats().bad_body;
            drain_wakes();
            CHECK(lk_asked(qn));
            rid = lk_next(&fetchc, qn);
            lk_found(f[0], &e, rid, zs, zn, 1, 1);
            if (kase) send_zone(f[0], &e, zn, 3, rid, zs + 100);                              /* (the zone, with another id) */
            else send_zone(f[0], &e, "other1.test.", 3, rid, zs);                            /* (another zone) */
            for (int t = 0; t < 200 && lk_stats().bad_body == b1; t++) usleep(5000);
            CHECK(lk_stats().bad_body == b1 + 1 && !in_memory("other1.test.") && !in_memory(zn) && park_places_used() == 1);
            CHECK(!wake_for(qn, &k, 100));
            send_zone(f[0], &e, zn, 3, rid, zs);                                              /* (the right one) */
            CHECK(wake_for(qn, &k, 5000) && !k.failed && in_memory(zn) && places_are(0, 2000));
        }
        /* two bodies for one request: the second is thrown away (the request is over when the first is installed) */
        drain_wakes();
        CHECK(lk_asked("w.body3.test."));
        rid = lk_next(&fetchc, "w.body3.test.");
        lk_found(f[0], &e, rid, 880003, "body3.test.", 1, 1);
        send_zone(f[0], &e, "body3.test.", 3, rid, 880003);
        send_zone(f[0], &e, "body3.test.", 4, rid, 880003);
        CHECK(wake_for("w.body3.test.", &k, 5000) && places_are(0, 2000));
        usleep(200000);
        CHECK(in_memory("body3.test.") && dbreg_zone_version("default", "body3.test.", &sid, &sr) && sr == 3);
        /* a second answer after the first: no part of the request; the body that follows the first is the one that counts */
        drain_wakes();
        CHECK(lk_asked("w.body4.test."));
        rid = lk_next(&fetchc, "w.body4.test.");
        lk_found(f[0], &e, rid, 880004, "body4.test.", 1, 1);
        lk_none(f[0], &e, rid);
        send_zone(f[0], &e, "body4.test.", 3, rid, 880004);
        CHECK(wake_for("w.body4.test.", &k, 5000) && in_memory("body4.test.") && places_are(0, 2000));
        /* an answer that names a zone that does not enclose the name: the request fails, and the body that follows is thrown away */
        drain_wakes();
        CHECK(lk_asked("w.evil.test."));
        rid = lk_next(&fetchc, "w.evil.test.");
        lk_found(f[0], &e, rid, 880005, "other5.test.", 1, 1);
        CHECK(wake_for("w.evil.test.", &k, 5000) && places_are(0, 2000));
        send_zone(f[0], &e, "other5.test.", 3, rid, 880005);
        usleep(200000);
        {
            store_zone_t lz;
            CHECK(!in_memory("other5.test.") && !zrec(st, "other5.test", &lz));
        }
        /* the body cannot be read: ZONE_FAILED with the request id and the zone's name; the queries are woken (not failed), the record stays (known) for the fetch that a query then asks for */
        drain_wakes();
        CHECK(lk_asked("w.knownz.test."));
        rid = lk_next(&fetchc, "w.knownz.test.");
        lk_found(f[0], &e, rid, 777999, "knownz.test.", 1, 1);
        kdb_enc_begin(&e, KDB_T_ZONE_FAILED);
        kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, "knownz.test."); kdb_enc_i64(&e, 3, 777999); kdb_enc_str(&e, 4, "reading the records: the database is busy"); kdb_enc_u64(&e, 5, rid);
        kdb_enc_end(&e);
        ch_send(f[0], &e);
        CHECK(wake_for("w.knownz.test.", &k, 5000) && k.failed && k.ask == 0 && places_are(0, 2000));       /* (the lookup found the zone and the database could not give it: the queries are told at once (dropped and counted, store.lookup.drop.failed), not left to park-timeout) */
        {
            store_zone_t lz;
            CHECK(zrec(st, "knownz.test", &lz) && lz.state == STORE_STATE_KNOWN && !in_memory("knownz.test."));
        }
        /* the claim of a lookup is a key of its own: a lookup of the name "apex6.test." in flight does not hold the mark of the zone "apex6.test." (its fetch is not the duplicate of the lookup) */
        drain_wakes();
        CHECK(lk_asked("apex6.test."));
        rid = lk_next(&fetchc, "apex6.test.");
        CHECK(park_claim_held(park_lookup_claim_key("default", "apex6.test.")) && !park_claim_held(park_claim_key("default", "apex6.test.")));
        /* the name is the zone's apex and the body fails: the queries of the name are failed too (they share the key with the zone's) */
        lk_found(f[0], &e, rid, 880066, "apex6.test.", 1, 1);
        kdb_enc_begin(&e, KDB_T_ZONE_FAILED);
        kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, "apex6.test."); kdb_enc_i64(&e, 3, 880066); kdb_enc_str(&e, 4, "reading the records: the database is busy"); kdb_enc_u64(&e, 5, rid);
        kdb_enc_end(&e);
        ch_send(f[0], &e);
        CHECK(wake_for("apex6.test.", &k, 5000) && k.failed && k.ask == 0 && places_are(0, 2000) && claim_gone(park_lookup_claim_key("default", "apex6.test."), 2000));
        /* the loader says "busy" (KDB_FETCH_BUSY_REASON): overload, not a failure: the queries that wait are dropped (a wake with PARK_ASK_DROP: counted store.park.drop.queue / store.lookup.drop.queue at their workers), not
         * answered SERVFAIL.  Once for the lookup itself, once for the body of the zone that it found */
        drain_wakes();
        CHECK(lk_asked("w.busy1.test."));
        rid = lk_next(&fetchc, "w.busy1.test.");
        kdb_enc_begin(&e, KDB_T_ZONE_FAILED);
        kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, "w.busy1.test."); kdb_enc_i64(&e, 3, 880068); kdb_enc_str(&e, 4, KDB_FETCH_BUSY_REASON); kdb_enc_u64(&e, 5, rid);
        kdb_enc_end(&e);
        ch_send(f[0], &e);
        CHECK(wake_for("w.busy1.test.", &k, 5000) && !k.failed && k.ask == PARK_ASK_DROP && places_are(0, 2000));
        drain_wakes();
        CHECK(lk_asked("w.busy2.test."));
        rid = lk_next(&fetchc, "w.busy2.test.");
        lk_found(f[0], &e, rid, 880067, "busy2.test.", 1, 1);
        kdb_enc_begin(&e, KDB_T_ZONE_FAILED);
        kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, "busy2.test."); kdb_enc_i64(&e, 3, 880067); kdb_enc_str(&e, 4, KDB_FETCH_BUSY_REASON); kdb_enc_u64(&e, 5, rid);
        kdb_enc_end(&e);
        ch_send(f[0], &e);
        CHECK(wake_for("w.busy2.test.", &k, 5000) && !k.failed && k.ask == PARK_ASK_DROP && places_are(0, 2000));
        CHECK(db_recon_delete("default", 880067, NULL) == 1);                                    /* (the record of the zone that the lookup found stays known, and the fill would ask for its body some time later: it goes) */

    }

    /* -- 5. two names of one zone asked for at once: the first answer starts the fetch of the zone, the second finds it on its way (or in memory): its body is read through and thrown away, the zone is installed once,
     *       and both queries are woken */
    {
        drain_wakes();
        CHECK(lk_asked("a.skip.test.") && lk_asked("b.skip.test."));
        const uint64_t ra = lk_next(&fetchc, "a.skip.test."), rb = lk_next(&fetchc, "b.skip.test.");
        CHECK(places_are(2, 2000));
        lk_found(f[0], &e, ra, 990001, "skip.test.", 1, 1);
        lk_found(f[0], &e, rb, 990001, "skip.test.", 1, 1);
        CHECK(wake_for("b.skip.test.", &k, 5000) && !k.failed && !in_memory("skip.test."));        /* (not the body's: it is not read) */
        const uint64_t bad0 = lk_stats().bad_body;
        send_zone(f[0], &e, "skip.test.", 3, ra, 990001);
        CHECK(wake_for("a.skip.test.", &k, 5000) && in_memory("skip.test.") && places_are(1, 2000));
        send_zone(f[0], &e, "skip.test.", 4, rb, 990001);                                         /* (the loader sends it all the same) */
        CHECK(places_are(0, 5000) && lk_stats().bad_body == bad0 && dbreg_zone_version("default", "skip.test.", &sid, &sr) && sr == 3);
    }

    /* -- 6. the places: the lookups may take three quarters of fetch-concurrency (6 of 8); the rest of them wait in a queue of their own, a fetch of a zone is not held up by them, each answer frees its place at once
     *       and the next lookup goes, and a lookup that waits longer than park-timeout (1 s) is dropped and its queries woken */
    {
        drain_wakes();
        char nm[40];
        uint64_t qr[10];
        const uint64_t exp0 = lk_stats().expired;
        const int64_t ta = mono_ms();
        for (int i = 0; i < 10; i++) {
            snprintf(nm, sizeof(nm), "q%d.nz.test.", i);
            CHECK(lk_asked(nm));
        }
        const int64_t tb = mono_ms();
        for (int i = 0; i < 6; i++) {
            snprintf(nm, sizeof(nm), "q%d.nz.test.", i);
            qr[i] = lk_next(&fetchc, nm);
        }
        CHECK(!ch_next(&fetchc, &m, 300));                                                        /* (the share is used: the others wait) */
        CHECK(lk_are(6, 6, 4, 2000));
        lk_none(f[0], &e, qr[0]);                                                                 /* (the answer "none" gives the place back, and the oldest that waited goes out) */
        qr[6] = lk_next(&fetchc, "q6.nz.test.");
        CHECK(lk_stats().in_flight == 6 && lk_stats().pending == 3 && park_places_used() == 6);
        CHECK(park_fetch_request(0, "default", "knownz.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));        /* (a zone that the store knows: the two places that are left are its) */
        CHECK(ch_next(&fetchc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_FETCH_REQ && m.u.fetch_req.mode == KDB_FETCH_FULL && strcmp(m.u.fetch_req.name, "knownz.test.") == 0 && places_are(7, 2000));
        send_zone(f[0], &e, "knownz.test.", 3, m.u.fetch_req.request_id, 777999);
        CHECK(wake_for("knownz.test.", &k, 5000) && !k.failed && in_memory("knownz.test.") && places_are(6, 2000));
        for (int i = 7; i < 10; i++) {                                                            /* (the three that are left wait their park-timeout out: dropped, their queries woken, nothing is asked) */
            snprintf(nm, sizeof(nm), "q%d.nz.test.", i);
            CHECK(wake_for(nm, &k, 5000) && !k.failed && k.ask == PARK_ASK_DROP);                 /* (the queries are dropped, not woken to be refused) */
        }
        const int64_t tc = mono_ms();
        CHECK_MSG(tc - ta >= 990 && tc - tb <= 2800, "three lookups that wait were dropped %lld to %lld ms after they were asked for (park-timeout is 1 s)", (long long)(tc - tb), (long long)(tc - ta));
        CHECK(lk_settled(exp0 + 3, 2000) && !ch_next(&fetchc, &m, 300));
        for (int i = 1; i <= 6; i++) lk_none(f[0], &e, qr[i]);
        CHECK(lk_are(0, 0, -1, 3000));
        /* the claim of a name that was dropped is free: it can be asked for again */
        CHECK(lk_asked("q7.nz.test."));
        rid = lk_next(&fetchc, "q7.nz.test.");
        lk_none(f[0], &e, rid);
        CHECK(places_are(0, 3000));
    }
    /* -- 7. the queue is full: the lookups that find it so are dropped (their queries get the key of a drop, nothing is answered), the claim of their name is free, `shed` counts them; the ones that wait in it
     *       are dropped when their time is up (`expired`) */
    {
        drain_wakes();
        char nm[40];
        uint64_t sr[6];
        const uint64_t shed0 = lk_stats().shed, exp0 = lk_stats().expired, rem0 = lk_stats().remembered, rel0 = lk_stats().remember_releases;
        atomic_store(&db_ingest_test_lq_max, 3);
        const int64_t t_ask7 = mono_ms();
        for (int i = 0; i < 12; i++) {
            snprintf(nm, sizeof(nm), "s%d.nz.test.", i);
            CHECK(lk_asked(nm));
        }
        int rw = 0;                                                                             /* (the three that find the queue full are shed as the asks are taken, before any answer: wait for that) */
        while (rw < 5000 && lk_stats().remembered < rem0 + 3) { usleep(1000); rw++; }             /* (the counter of the shed goes up before the name is remembered) */
        const int64_t t_shed = mono_ms();                                                       /* (the sheds are done; the check below looks at this moment, not after the waits: a slow runner may pass park-timeout) */
        const store_lookup_t ls7 = lk_stats();
        CHECK_MSG(ls7.remembered >= rem0 + 3 && ls7.shed == shed0 + 3, "remembered %llu, want %llu or more after %d ms (shed %llu from %llu, expired %llu from %llu)", (unsigned long long)ls7.remembered,
                  (unsigned long long)(rem0 + 3), rw, (unsigned long long)ls7.shed, (unsigned long long)shed0, (unsigned long long)ls7.expired, (unsigned long long)exp0);
        for (int i = 0; i < 6; i++) {
            snprintf(nm, sizeof(nm), "s%d.nz.test.", i);
            sr[i] = lk_next(&fetchc, nm);
        }
        CHECK(!ch_next(&fetchc, &m, 300));
        CHECK(lk_stats().in_flight == 6 && lk_stats().pending == 3 && lk_stats().shed == shed0 + 3);
        for (int i = 9; i < 12; i++) {
            snprintf(nm, sizeof(nm), "s%d.nz.test.", i);
            CHECK_MSG(park_shed_held(park_lookup_claim_key("default", nm), t_shed), "%s not held %lld ms after the asks: remembered %llu from %llu, releases %llu from %llu",   /* (a name that was shed is remembered: its worker asks no more for it) */
                      nm, (long long)(t_shed - t_ask7), (unsigned long long)ls7.remembered, (unsigned long long)rem0, (unsigned long long)ls7.remember_releases, (unsigned long long)rel0);
            CHECK(wake_for(nm, &k, 5000) && k.ask == PARK_ASK_DROP && !k.failed && claim_gone(park_lookup_claim_key("default", nm), 2000));
        }
        CHECK(!shed_held_now("s0.nz.test.") && !shed_held_now("s8.nz.test."));                    /* (the ones that were asked for, or wait, are not) */
        for (int i = 6; i < 9; i++) {
            snprintf(nm, sizeof(nm), "s%d.nz.test.", i);
            CHECK(wake_for(nm, &k, 5000) && k.ask == PARK_ASK_DROP);
            CHECK(shed_held_now(nm));                                                             /* (and so are the ones whose time was up in the queue) */
        }
        CHECK(lk_settled(exp0 + 3, 2000) && !ch_next(&fetchc, &m, 200));
        CHECK(lk_stats().remembered == rem0 + 6);
        for (int i = 0; i < 6; i++) lk_none(f[0], &e, sr[i]);
        CHECK(places_are(0, 3000));
        /* the thread has caught up (no queue, places free): the names are forgotten, so that the next query for them asks again */
        for (int t = 0; t < 400 && shed_held_now("s7.nz.test."); t++) usleep(5000);
        CHECK(!shed_held_now("s7.nz.test.") && !shed_held_now("s6.nz.test.") && lk_stats().remember_releases >= rel0 + 1);
        atomic_store(&db_ingest_test_lq_max, 0);
    }

    /* -- 8. with a fetch-rate, and with the zones in memory above the hard line of memory-limit, the Backend asks mode 2 (no body: the rate counts the zones read for queries, and the fetches wait for room);
     *       the zone that the answer names is recorded as ever */
    {
        for (int kase = 0; kase < 2; kase++) {
            drain_wakes();
            if (kase == 0) {
                lk_cfg("fetch-rate 5;", 5, 0);
            } else {
                lk_cfg("memory-limit 1024g;", 0, 100000);
                zone_bytes_resident_add(ZBYTES_DB, 1000000);
                CHECK(dbreg_cache_over_limit());
            }
            const uint64_t body0 = lk_stats().body_inline;
            const char *qn = kase ? "w.limz.test." : "w.ratez.test.", *zn = kase ? "limz.test." : "ratez.test.";
            CHECK(lk_asked(qn));
            rid = lk_next_mode(&fetchc, qn, KDB_FETCH_LOOKUP);
            lk_found(f[0], &e, rid, kase ? 991001 : 991000, zn, 1, 1);
            CHECK(wake_for(qn, &k, 5000) && !k.failed && places_are(0, 2000) && lk_stats().body_inline == body0);        /* (a lookup, no body: the request is over at the answer) */
            CHECK(!ch_next(&fetchc, &m, 200));
            CHECK(db_recon_delete("default", kase ? 991001 : 991000, NULL) == 1);
            if (kase) zone_bytes_resident_add(ZBYTES_DB, -1000000);
            lk_cfg("", 0, 0);
            drain_wakes();
            CHECK(lk_asked("w.back.test."));                                                    /* (the settings are gone: mode 3 again) */
            rid = lk_next(&fetchc, "w.back.test.");
            lk_none(f[0], &e, rid);
            CHECK(wake_for("w.back.test.", &k, 5000) && places_are(0, 2000));
        }
    }

    /* -- 8a. a lookup that gets no answer is over after the time of a request, and not much later */
    {
        drain_wakes();
        CHECK(lk_asked("w.lno.test."));
        CHECK(lk_next(&fetchc, "w.lno.test.") != 0);
        const int64_t was = g_ing_fetch_timeout_ms, t0 = mono_ms();
        g_ing_fetch_timeout_ms = 1000;
        const bool woken = wake_for("w.lno.test.", &k, 8000);
        const int64_t el = mono_ms() - t0;
        g_ing_fetch_timeout_ms = was;
        CHECK_MSG(woken && el >= 900 && el <= 2600, "a lookup without an answer: over %d, after %lld ms (want 1 s, 2 s when the loader has just said something)", woken, (long long)el);
        CHECK(lk_are(0, 0, -1, 2000));
    }

    /* -- 8b. the bodies of lookups that do not come in time: they are waited for still, and hold nothing that another request could use: not the share of the lookups, and they are no pressure of queries */
    uint64_t late_found = 0, late_inline = 0;
    {
        enum { LN = 6 };                                                                           /* (the share of the lookups at fetch-concurrency 8) */
        char qn[32], zn[32];
        uint64_t ids[LN];
        const uint64_t f0 = lk_stats().found, i0 = lk_stats().body_inline;
        drain_wakes();
        for (int i = 0; i < LN; i++) {
            snprintf(qn, sizeof(qn), "w.lt%d.test.", i);
            CHECK(lk_asked(qn));
            ids[i] = lk_next(&fetchc, qn);
            lk_found(f[0], &e, ids[i], 992000 + i, qn + 2, 1, 1);
        }
        CHECK_MSG(lk_are(LN, LN, -1, 2000), "%d lookups: %u places, %u out: the case shows nothing", LN, (unsigned)park_places_used(), (unsigned)lk_stats().in_flight);
        const int64_t was = g_ing_fetch_timeout_ms, t0 = mono_ms();
        g_ing_fetch_timeout_ms = 1000;
        while (mono_ms() - t0 < 10000 && (park_places_used() != 0 || lk_stats().in_flight != 0)) usleep(20000);
        const int64_t el = mono_ms() - t0;
        g_ing_fetch_timeout_ms = was;
        CHECK_MSG(el <= 2500, "the bodies of lookups were waited for %lld ms with their places (the time of a request is 1 s)", (long long)el);
        printf("  %d lookups whose bodies are late: %u places and %u of the share after %lld ms\n", LN, (unsigned)park_places_used(), (unsigned)lk_stats().in_flight, (long long)(mono_ms() - t0));
        CHECK_MSG(park_places_used() == 0 && lk_stats().in_flight == 0, "%d late bodies of lookups hold %u places and %u of the lookups' share after %lld ms (want none)", LN, (unsigned)park_places_used(),
                  (unsigned)lk_stats().in_flight, (long long)(mono_ms() - t0));
        drain_wakes();
        CHECK(lk_asked("w.ltx.test."));
        const bool asked = ch_next(&fetchc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_FETCH_REQ && strcmp(m.u.fetch_req.name, "w.ltx.test.") == 0;
        CHECK_MSG(asked, "%d late bodies of lookups: another name is not looked up", LN);
        if (asked) {
            CHECK_MSG(m.u.fetch_req.has_fgp && m.u.fetch_req.fg_pressure <= 2, "the request says a pressure of %u with one query that waits and %d late bodies (want 1 or 2)", (unsigned)m.u.fetch_req.fg_pressure, LN);
            lk_none(f[0], &e, m.u.fetch_req.request_id);
            CHECK(wake_for("w.ltx.test.", &k, 5000));
        }
        for (int i = 0; i < LN; i++) {
            snprintf(zn, sizeof(zn), "lt%d.test.", i);
            send_zone(f[0], &e, zn, 3, ids[i], 992000 + i);
            for (int w = 0; w < 1000 && !in_memory(zn); w++) usleep(5000);
            CHECK_MSG(in_memory(zn), "%s: the late body came and was not taken", zn);
        }
        /* ... given back once: the counts are those of no request */
        drain_wakes();
        CHECK(lk_are(0, 0, -1, 2000));
        CHECK(lk_asked("w.lty.test."));
        rid = lk_next(&fetchc, "w.lty.test.");
        CHECK(rid != 0 && lk_are(1, 1, -1, 2000));
        lk_none(f[0], &e, rid);
        CHECK(wake_for("w.lty.test.", &k, 5000) && lk_are(0, 0, -1, 2000));
        late_found = lk_stats().found - f0;
        late_inline = lk_stats().body_inline - i0;
    }

    /* -- 9. the loader is replaced while lookups wait for an answer (fetch_renew()): after the HELLO of the new one a lookup that waits for the answer is asked again, in the mode that loader has; one whose body is on
     *       its way is asked again as the fetch of its zone; one whose body was not wanted (LKS_SKIP) has nothing to wait for and is over */
    {
        drain_wakes();
        CHECK(lk_asked("r1.adopt.test."));
        const uint64_t r1 = lk_next(&fetchc, "r1.adopt.test.");
        CHECK(lk_asked("a.skip2.test.") && lk_asked("b.skip2.test."));
        const uint64_t ra = lk_next(&fetchc, "a.skip2.test."), rb = lk_next(&fetchc, "b.skip2.test.");
        lk_found(f[0], &e, ra, 990101, "skip2.test.", 1, 1);
        lk_found(f[0], &e, rb, 990101, "skip2.test.", 1, 1);
        CHECK(wake_for("b.skip2.test.", &k, 5000) && !k.failed && places_are(3, 2000));
        close(a[0]);                                                                               /* (the loader goes) */
        close(f[0]);
        for (int t = 0; t < 400 && db_ingest_lookup_ready(); t++) usleep(5000);
        CHECK(!db_ingest_lookup_ready());
        int a2[2], f2[2];
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, a2) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, f2) == 0);
        hand_over(cs[0], a2[1], f2[1]);
        static ch_t mainc2, fetchc2;
        ch_init(&mainc2, a2[0], KDB_FROM_BACKEND);
        ch_init_fetch(&fetchc2, f2[0], KDB_FROM_BACKEND);
        CHECK(!ch_next(&fetchc2, &m, 300));                                                    /* (nothing before the HELLO) */
        kdb_enc_begin(&e, KDB_T_HELLO);
        kdb_enc_u16(&e, 1, KDB_VERSION); kdb_enc_str(&e, 2, "test-loader-2"); kdb_enc_str(&e, 3, "sqlite3"); kdb_enc_u32(&e, 4, 4243); kdb_enc_u32(&e, 5, (KDB_FEAT_STORE | KDB_FEAT_LOOKUP) | KDB_FEAT_IMAGE); kdb_enc_u32(&e, 6, ZONE_IMAGE_VERSION);
        kdb_enc_end(&e);
        ch_send(a2[0], &e);
        CHECK(ch_next(&mainc2, &m, ANSWER_WAIT_MS) && m.type == KDB_T_CONFIG);
        const uint64_t r1n = lk_next_mode(&fetchc2, "r1.adopt.test.", KDB_FETCH_LOOKUP);      /* (mode 3 asked again as mode 2: this loader does not say it has the body) */
        CHECK(r1n > r1);
        CHECK(ch_next(&fetchc2, &m, ANSWER_WAIT_MS) && m.type == KDB_T_FETCH_REQ && m.u.fetch_req.request_id > ra && m.u.fetch_req.mode == KDB_FETCH_FULL && strcmp(m.u.fetch_req.name, "skip2.test.") == 0 &&
              m.u.fetch_req.source_id == 990101);
        const uint64_t ran = m.u.fetch_req.request_id;
        CHECK(!ch_next(&fetchc2, &m, 300));                                                    /* (the one that was to be read through is not asked again) */
        CHECK(wake_for("b.skip2.test.", &k, 5000) && !k.failed && places_are(2, 2000));        /* (it is over: its place is back, its queries woken once more) */
        send_zone(f2[0], &e, "skip2.test.", 3, ran, 990101);
        CHECK(wake_for("a.skip2.test.", &k, 5000) && in_memory("skip2.test.") && places_are(1, 2000));
        lk_none(f2[0], &e, r1n);
        CHECK(wake_for("r1.adopt.test.", &k, 5000) && places_are(0, 2000));
        CHECK(db_ingest_lookup_ready());
        drain_wakes();
        CHECK(lk_asked("w.after.test."));                                                       /* (the new loader has no body bit: mode 2) */
        rid = lk_next_mode(&fetchc2, "w.after.test.", KDB_FETCH_LOOKUP);
        lk_none(f2[0], &e, rid);
        CHECK(wake_for("w.after.test.", &k, 5000) && places_are(0, 2000));
        close(a2[0]);                                                                              /* (the loader goes again) */
        close(f2[0]);
        for (int t = 0; t < 400 && db_ingest_lookup_ready(); t++) usleep(5000);
        CHECK(!db_ingest_lookup_ready());
        /* the loader is away: a query for a name that no stored zone covers still waits for a lookup (the pass is not over), and the lookup waits in the queue for the loader; when its time is up it is dropped (a wake
         * with PARK_ASK_DROP: nothing is answered), it is not woken as "no zone" (REFUSED) */
        CHECK(db_ingest_lookup_wanted());
        drain_wakes();
        CHECK(lk_asked("away1.test."));
        CHECK(wake_for("away1.test.", &k, 6000) && !k.failed && k.ask == PARK_ASK_DROP);
        CHECK(claim_gone(park_lookup_claim_key("default", "away1.test."), 2000));
    }
    {
        const store_lookup_t ls = lk_stats();
        printf("  (lookups: asked %llu, found %llu, none %llu, failed %llu, body_inline %llu, bad_body %llu, covered %llu, expired %llu)\n", (unsigned long long)ls.asked, (unsigned long long)ls.found,
               (unsigned long long)ls.none, (unsigned long long)ls.failed, (unsigned long long)ls.body_inline, (unsigned long long)ls.bad_body, (unsigned long long)ls.covered, (unsigned long long)ls.expired);
        CHECK(ls.body_inline == 10 + late_inline && ls.found == 14 + late_found && ls.in_flight == 0 && ls.pending == 0 && ls.shed == 4);
    }
    printf("%d checks, %d failed\n", g_checks, g_failed);
    fflush(stdout);
    test_exit(g_failed ? 1 : 0);
}

/* ---------------------------------------------------------------- 0.7 M2: the reconcile thread and the group commit (phase 8) */
/* Part A: the entries of a pass applied in groups (db_recon_entry_n()) are what the same entries applied one at a time (db_recon_entry()) are: the same result of every entry, the same records, the same
 * counters of the pass, the same sweep.  Two views of one store, one for each way; the entries are those of a manifest with all its traps (a name that two ids claim, an id that two names claim, secondary
 * zones, stamps that change, unstamped zones, a forced entry, the root zone and a name that is too long for the store). */
static uint64_t mix64(uint64_t x) {
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdull;
    x ^= x >> 33;
    x *= 0xc4ceb9fe1a85ec53ull;
    x ^= x >> 33;
    return x;
}
typedef struct { db_recon_entry_t e; char name[400]; } gr_t;
static void gr_make(gr_t *g, uint64_t K, unsigned pool) {
    uint64_t r = mix64(K * 0x9e3779b97f4a7c15ull + 4242);
    unsigned i = (unsigned)(r % pool);
    memset(g, 0, sizeof(*g));
    unsigned p = (unsigned)((r >> 20) % 1000);
    if (p < 8) snprintf(g->name, sizeof(g->name), ".");
    else if (p < 14) { memset(g->name, 'a', 300); g->name[300] = '.'; g->name[301] = '\0'; g->name[63] = '.'; g->name[127] = '.'; g->name[191] = '.'; }
    else snprintf(g->name, sizeof(g->name), "g%u.test.", i);
    g->e.name = g->name;
    g->e.source_id = (int64_t)(7000 + i);
    unsigned q = (unsigned)((r >> 32) % 100);
    if (q < 12) g->e.source_id = (int64_t)(7000 + (unsigned)((r >> 40) % pool));      /* another zone's id: a rename, or a name taken over */
    else if (q < 15) g->e.source_id = 0;
    g->e.kind = ((r >> 48) % 100) < 12 ? KDB_ZK_SECONDARY : KDB_ZK_PRIMARY;
    unsigned s = (unsigned)((r >> 52) % 10);
    g->e.stamped = s < 8;
    g->e.gen = (r >> 56) % 3;
    g->e.time = g->e.gen * 10;
    g->e.has_serial = !g->e.stamped && s == 8;
    g->e.serial = (uint32_t)(r >> 58);
    g->e.force = ((r >> 10) % 100) < 4;
}
static void recon_snapshot(store_t *st, int vid, char (*names)[130], int *nz, uint8_t *state, uint16_t *flags, uint64_t *gen, int64_t *sid, int cap) {
    uint32_t cur = 0;
    store_zone_t z;
    int n = 0;
    store_read_lock();
    while (store_iter(st, &cur, &z) > 0) {
        if (z.view != (uint16_t)vid || n >= cap) continue;
        snprintf(names[n], 130, "%.120s", z.name);
        state[n] = z.state; flags[n] = z.flags; gen[n] = z.stamp_gen ^ (z.stamp_time << 8); sid[n] = z.source_id;
        n++;
    }
    store_read_unlock();
    *nz = n;
}
static int g_sort_names_cmp(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

/* review of M2: the answer of a lookup (the ingest thread: db_recon_lookup()) that comes during a pass is newer than the page of the pass (the loader read the page some time before the reconcile thread
 * applies it, an answer when it is asked for): the entry of the pass leaves the record as the answer made it, and the sweep does not delete the zone that only the answer listed */
static bool lkv_record(store_t *st, int64_t sid, store_zone_t *z) {
    const int vid = store_view_id(st, "lkv");
    bool ok = false;
    store_read_lock();
    const uint32_t zid = vid >= 0 ? store_find_source(st, (uint16_t)vid, sid, (uint16_t)vid) : STORE_NONE;
    ok = zid != STORE_NONE && store_zone_get(st, zid, z) == 0;
    store_read_unlock();
    return ok;
}
/* 0.7 review: the state of the reconcile (RC in dns_db_store.c) is read by the control thread (db_recon_status(): karictl store, dbstatus) and by the ingest thread (a lookup's answer: lk_mark())
 * while the reconcile thread runs a pass.  This thread does both, all the time, while the test runs passes; under ThreadSanitizer (test_db_store-tsan) a field read or written outside RC.mu is a
 * report.  What the status says must hold together: a pass that is active names its view. */
static _Atomic bool g_rcs_stop;
static _Atomic uint64_t g_rcs_reads, g_rcs_active_seen, g_rcs_bad;
static void *recon_status_reader(void *arg) {
    (void)arg;
    db_recon_entry_t a;
    memset(&a, 0, sizeof(a));
    a.source_id = 6501; a.name = "lk0.rcs.test."; a.kind = KDB_ZK_PRIMARY; a.stamped = true; a.time = 10;
    uint64_t k = 0;
    while (!atomic_load(&g_rcs_stop)) {
        db_recon_status_t rs;
        db_recon_status(&rs);
        if (rs.active) {
            atomic_fetch_add(&g_rcs_active_seen, 1);
            if (strcmp(rs.view, "rcs") != 0) atomic_fetch_add(&g_rcs_bad, 1);
        }
        if (++k % 16 == 0) {                                                   /* (the ingest thread's side: an answer of a lookup during the pass) */
            a.gen = k;
            uint32_t lz = STORE_NONE;
            (void)db_recon_lookup("rcs", &a, &lz);
        }
        atomic_fetch_add(&g_rcs_reads, 1);
    }
    return NULL;
}
static void recon_status_during_pass(void) {
    printf("  [the state of the reconcile read from other threads during passes (review: RC.mu)]\n");
    char why[200];
    db_recon_end_t o;
    db_recon_entry_t e[8];
    char names[8][64];
    int res[8];
    uint32_t zid[8];
    memset(e, 0, sizeof(e));
    for (int i = 0; i < 8; i++) {
        snprintf(names[i], sizeof(names[i]), "z%d.rcs.test.", i);
        e[i].source_id = 6400 + i; e[i].name = names[i]; e[i].kind = KDB_ZK_PRIMARY; e[i].stamped = true; e[i].gen = 1; e[i].time = 10;
    }
    atomic_store(&g_rcs_stop, false);
    atomic_store(&g_rcs_active_seen, 0);
    atomic_store(&g_rcs_bad, 0);
    pthread_t th;
    CHECK(pthread_create(&th, NULL, recon_status_reader, NULL) == 0);
    for (int pass = 0; pass < 20; pass++) {
        CHECK(db_recon_begin("rcs", 8, true, why, sizeof(why)));
        for (int i = 0; i < 8; i++) e[i].gen = (uint64_t)pass + 1;
        db_recon_entry_n(e, 4, res, zid);
        /* (the reader has read the state at least once while this pass is open: a bounded wait, 5 s) */
        const uint64_t r0 = atomic_load(&g_rcs_reads);
        for (int w = 0; w < 5000 && atomic_load(&g_rcs_reads) < r0 + 2; w++) usleep(1000);
        db_recon_entry_n(e + 4, 4, res, zid);
        db_recon_end(true, 0, false, 0, NULL, 0, &o);
        CHECK_MSG(!o.failed, "pass %d failed", pass);
    }
    atomic_store(&g_rcs_stop, true);
    pthread_join(th, NULL);
    CHECK_MSG(atomic_load(&g_rcs_bad) == 0 && atomic_load(&g_rcs_active_seen) > 0, "status during the passes: %llu reads saw a pass, %llu named another view",
              (unsigned long long)atomic_load(&g_rcs_active_seen), (unsigned long long)atomic_load(&g_rcs_bad));
}
static void recon_lookup_in_pass(store_t *st) {
    printf("  [A2: the answer of a lookup during a pass]\n");
    char why[200];
    db_recon_end_t o;
    db_recon_entry_t e[2];
    int res[2];
    uint32_t zid[2];
    memset(e, 0, sizeof(e));
    e[0].source_id = 6001; e[0].name = "p1.lk.test."; e[0].kind = KDB_ZK_PRIMARY; e[0].stamped = true; e[0].gen = 1; e[0].time = 10;
    e[1].source_id = 6002; e[1].name = "p2.lk.test."; e[1].kind = KDB_ZK_PRIMARY; e[1].stamped = true; e[1].gen = 1; e[1].time = 10;
    CHECK(db_recon_begin("lkv", 2, true, why, sizeof(why)));
    db_recon_entry_n(e, 2, res, zid);
    db_recon_end(true, 0, false, 0, NULL, 0, &o);
    CHECK(res[0] == DBR_NEW && res[1] == DBR_NEW && o.deleted == 0);
    /* the second pass: the answers of two lookups come first (p1 with a newer stamp, n1 a zone that the page does not list), then the page the loader read earlier: p1 with the old stamp and p2 */
    CHECK(db_recon_begin("lkv", 2, true, why, sizeof(why)));
    db_recon_entry_t a1 = e[0], n1;
    a1.gen = 5; a1.time = 50;
    memset(&n1, 0, sizeof(n1));
    n1.source_id = 6003; n1.name = "n1.lk.test."; n1.kind = KDB_ZK_PRIMARY; n1.stamped = true; n1.gen = 1; n1.time = 10;
    uint32_t lz = STORE_NONE;
    CHECK(db_recon_lookup("lkv", &a1, &lz) == DBR_CHANGED && lz != STORE_NONE);
    CHECK(db_recon_lookup("lkv", &n1, &lz) == DBR_NEW && lz != STORE_NONE);
    db_recon_entry_n(e, 2, res, zid);                                         /* (p1 with gen 1, p2 as before) */
    CHECK_MSG(res[0] == DBR_SAME && res[1] == DBR_PENDING, "the page after the answers: %d %d", res[0], res[1]);      /* (p1: the answer stays; p2: the same stamp, no body yet) */
    store_zone_t z;
    CHECK(lkv_record(st, 6001, &z) && z.stamp_gen == 5 && z.stamp_time == 50);        /* (the answer's stamp stays: the old page did not take it back) */
    db_recon_end(true, 0, false, 0, NULL, 0, &o);
    CHECK_MSG(o.deleted == 0 && o.unlisted == 0, "the sweep deleted %llu, unlisted %llu: the zone of the answer is not unlisted", (unsigned long long)o.deleted, (unsigned long long)o.unlisted);
    CHECK(lkv_record(st, 6003, &z) && lkv_record(st, 6001, &z) && lkv_record(st, 6002, &z));
    /* a pass that does not list the zone and has no answer for it: swept as ever */
    CHECK(db_recon_begin("lkv", 2, true, why, sizeof(why)));
    db_recon_entry_n(e, 2, res, zid);
    db_recon_end(true, 0, false, 0, NULL, 0, &o);
    CHECK_MSG(o.deleted == 1 && !lkv_record(st, 6003, &z), "the zone that no pass and no answer lists goes: deleted %llu", (unsigned long long)o.deleted);
}
/* review D-2: a zone the store cannot name (the root zone) that a complete pass does not list is forgotten only once the registry has deleted it, as the sweep of the records does: a delete
 * that fails keeps the zone (and the pass is failed: no cursor), the next pass deletes it.  (Before: the zone was forgotten first and the failure ignored: it stayed served, and no later
 * pass knew of it.) */
static void recon_un_sweep_fail(void) {
    printf("  [D-2: the sweep of a zone the store cannot name whose delete fails]\n");
    char why[200];
    db_recon_end_t o;
    db_recon_status_t rs;
    db_recon_entry_t e[2];
    uint32_t zid = STORE_NONE;
    memset(e, 0, sizeof(e));
    e[0].source_id = 6101; e[0].name = "."; e[0].kind = KDB_ZK_PRIMARY; e[0].stamped = true; e[0].gen = 1; e[0].time = 10;
    e[1].source_id = 6102; e[1].name = "p.unv.test."; e[1].kind = KDB_ZK_PRIMARY; e[1].stamped = true; e[1].gen = 1; e[1].time = 10;
    CHECK(db_recon_begin("unv", 2, true, why, sizeof(why)));
    CHECK(db_recon_entry(&e[0], &zid) == DBR_NEW);
    CHECK(db_recon_entry(&e[1], &zid) == DBR_NEW);
    db_recon_end(true, 0, false, 0, NULL, 0, &o);
    CHECK(!o.failed);
    db_recon_status(&rs);
    const uint64_t n0 = rs.nonstore;                                        /* (the other views of the store have such zones too) */
    CHECK(n0 >= 1);
    /* the root zone is gone from the database; the delete of the registry fails */
    atomic_store(&db_store_test_un_delete_fail, 1);
    CHECK(db_recon_begin("unv", 1, true, why, sizeof(why)));
    (void)db_recon_entry(&e[1], &zid);
    db_recon_end(true, 0, false, 0, NULL, 0, &o);
    db_recon_status(&rs);
    CHECK_MSG(o.failed && rs.nonstore == n0 && atomic_load(&db_store_test_un_delete_fail) == 0,
              "a failed delete keeps the zone and fails the pass: failed %d, zones the store cannot name %llu (were %llu)", o.failed, (unsigned long long)rs.nonstore, (unsigned long long)n0);
    /* the next pass deletes it */
    CHECK(db_recon_begin("unv", 1, true, why, sizeof(why)));
    (void)db_recon_entry(&e[1], &zid);
    db_recon_end(true, 0, false, 0, NULL, 0, &o);
    db_recon_status(&rs);
    CHECK_MSG(!o.failed && rs.nonstore == n0 - 1, "the next pass deletes it: failed %d, %llu (were %llu)", o.failed, (unsigned long long)rs.nonstore, (unsigned long long)n0);
}
/* review DB L-3: a zone a pass renames whose old name cannot be deleted (the registry's delete fails): the entry fails with the old record (it is still there, and listed), the pass
 * is failed and the failure counted; the next pass renames it.  (Before: the result was discarded; only the new name's record failing on the old one's source id failed the entry,
 * and it was not reported as listed.)  The same for a zone of the store that is renamed to a name the store cannot hold (the root zone). */
static bool renv_record(store_t *st, int64_t sid, store_zone_t *z) {
    const int vid = store_view_id(st, "renv");
    store_read_lock();
    const uint32_t zid = vid >= 0 ? store_find_source(st, (uint16_t)vid, sid, (uint16_t)vid) : STORE_NONE;
    const bool ok = zid != STORE_NONE && store_zone_get(st, zid, z) == 0;
    store_read_unlock();
    return ok;
}
static void recon_rename_delete_fail(store_t *st) {
    printf("  [L-3: a rename whose old name cannot be deleted]\n");
    char why[200];
    db_recon_end_t o;
    db_recon_entry_t e;
    store_zone_t z;
    db_store_counters_t c0, c1;
    uint32_t zid = STORE_NONE;
    memset(&e, 0, sizeof(e));
    e.source_id = 6201; e.name = "r1.renv.test."; e.kind = KDB_ZK_PRIMARY; e.stamped = true; e.gen = 1; e.time = 10;
    CHECK(db_recon_begin("renv", 1, true, why, sizeof(why)));
    CHECK(db_recon_entry(&e, &zid) == DBR_NEW);
    db_recon_end(true, 0, false, 0, NULL, 0, &o);
    CHECK(!o.failed && renv_record(st, 6201, &z));
    const uint32_t zold = z.zid;
    for (int k = 0; k < 2; k++) {                        /* k 0: to a name the store holds; 1: to the root zone (un_apply()) */
        e.name = k == 0 ? "r2.renv.test." : ".";
        db_store_counters(&c0);
        atomic_store(&db_store_test_ren_delete_fail, 1);
        CHECK(db_recon_begin("renv", 1, true, why, sizeof(why)));
        zid = STORE_NONE;
        const int r = db_recon_entry(&e, &zid);
        db_recon_end(true, 0, false, 0, NULL, 0, &o);
        db_store_counters(&c1);
        const bool kept = renv_record(st, 6201, &z) && z.zid == zold && strcmp(z.name, "r1.renv.test") == 0;
        CHECK_MSG(r == DBR_ERROR && o.failed && kept && c1.wt_errors == c0.wt_errors + 1 && atomic_load(&db_store_test_ren_delete_fail) == 0 && (k == 1 || zid == zold),
                  "rename %d: result %d, failed %d, old record kept %d (%s), store errors %llu -> %llu, zid %u (the old %u)", k, r, o.failed, kept, kept ? z.name : "-",
                  (unsigned long long)c0.wt_errors, (unsigned long long)c1.wt_errors, zid, zold);
    }
    /* the next pass renames it (to the root zone: a zone of the heap directory now; the record of the old name goes) */
    CHECK(db_recon_begin("renv", 1, true, why, sizeof(why)));
    const int r = db_recon_entry(&e, &zid);
    db_recon_end(true, 0, false, 0, NULL, 0, &o);
    CHECK_MSG(r == DBR_NEW && !o.failed && !renv_record(st, 6201, &z), "the next pass: result %d, failed %d", r, o.failed);
    /* and back to a name the store holds: the heap zone goes, the record is made */
    e.name = "r3.renv.test.";
    CHECK(db_recon_begin("renv", 1, true, why, sizeof(why)));
    CHECK(db_recon_entry(&e, &zid) == DBR_NEW);
    db_recon_end(true, 0, false, 0, NULL, 0, &o);
    CHECK(!o.failed && renv_record(st, 6201, &z) && strcmp(z.name, "r3.renv.test") == 0);
    /* a rename between names the store holds, the delete succeeds: renamed */
    e.name = "r4.renv.test.";
    CHECK(db_recon_begin("renv", 1, true, why, sizeof(why)));
    CHECK(db_recon_entry(&e, &zid) == DBR_RENAMED);
    db_recon_end(true, 0, false, 0, NULL, 0, &o);
    CHECK(!o.failed && renv_record(st, 6201, &z) && strcmp(z.name, "r4.renv.test") == 0);
}
/* The same for the zones of the heap directory (names the store cannot hold): a rename to another such name, a rename to a name the store holds, and the delete of a change.  The
 * heap zone is forgotten (or renamed) only once the registry has deleted its old element; a failure keeps it as it was and fails the entry (the pass) or the delete (-1, the
 * caller keeps no cursor).  (Before: the entry was renamed or forgotten first and the failure ignored, a failed delete of a change counted as deleted: the old element stayed
 * served and nothing knew of it.) */
static uint64_t hepv_nonstore(void) {
    db_recon_status_t rs;
    db_recon_status(&rs);
    return rs.nonstore;
}
static void recon_heap_delete_fail(void) {
    printf("  [L-3 siblings: the zones of the heap directory whose old element cannot be deleted]\n");
    char why[200], h1[260], h2[260];
    for (int k = 0; k < 256; k++) h1[k] = h2[k] = (k % 50 == 49) ? '.' : 'h';    /* 256 octets of text, no final dot: longer than a name of the store */
    h1[256] = h2[256] = '\0';
    h2[0] = 'g';
    db_recon_end_t o;
    db_recon_entry_t e;
    uint32_t zid = STORE_NONE;
    memset(&e, 0, sizeof(e));
    e.source_id = 6301; e.name = h1; e.kind = KDB_ZK_PRIMARY; e.stamped = true; e.gen = 1; e.time = 10;
    CHECK(db_recon_begin("hepv", 1, true, why, sizeof(why)));
    CHECK(db_recon_entry(&e, &zid) == DBR_NEW);
    db_recon_end(true, 0, false, 0, NULL, 0, &o);
    const uint64_t n0 = hepv_nonstore();
    CHECK(!o.failed && n0 >= 1);
    /* 1. a rename to another name the store cannot hold: the delete of the old element fails */
    e.name = h2;
    atomic_store(&db_store_test_ren_delete_fail, 1);
    CHECK(db_recon_begin("hepv", 1, true, why, sizeof(why)));
    int r = db_recon_entry(&e, &zid);
    db_recon_end(true, 0, false, 0, NULL, 0, &o);
    CHECK_MSG(r == DBR_ERROR && o.failed && hepv_nonstore() == n0 && atomic_load(&db_store_test_ren_delete_fail) == 0, "heap rename: result %d, failed %d", r, o.failed);
    e.name = h1;                                                            /* the entry still has the old name: the old name is the same zone */
    CHECK(db_recon_begin("hepv", 1, true, why, sizeof(why)));
    r = db_recon_entry(&e, &zid);
    db_recon_end(true, 0, false, 0, NULL, 0, &o);
    CHECK_MSG((r == DBR_SAME || r == DBR_PENDING) && !o.failed, "the entry kept the old name: result %d, failed %d", r, o.failed);
    e.name = h2;                                                            /* and the next pass renames it */
    CHECK(db_recon_begin("hepv", 1, true, why, sizeof(why)));
    r = db_recon_entry(&e, &zid);
    db_recon_end(true, 0, false, 0, NULL, 0, &o);
    CHECK_MSG(r == DBR_RENAMED && !o.failed && hepv_nonstore() == n0, "the next pass renames it: result %d, failed %d", r, o.failed);
    /* 2. a rename to a name the store holds: the heap element goes first */
    e.name = "s.hepv.test.";
    atomic_store(&db_store_test_ren_delete_fail, 1);
    CHECK(db_recon_begin("hepv", 1, true, why, sizeof(why)));
    r = db_recon_entry(&e, &zid);
    db_recon_end(true, 0, false, 0, NULL, 0, &o);
    CHECK_MSG(r == DBR_ERROR && o.failed && hepv_nonstore() == n0, "heap to store: result %d, failed %d, %llu zones the store cannot name (were %llu)", r, o.failed,
              (unsigned long long)hepv_nonstore(), (unsigned long long)n0);
    e.name = h2;                                                            /* (back for case 3: the entry is as it was) */
    CHECK(db_recon_begin("hepv", 1, true, why, sizeof(why)));
    r = db_recon_entry(&e, &zid);
    db_recon_end(true, 0, false, 0, NULL, 0, &o);
    CHECK_MSG((r == DBR_SAME || r == DBR_PENDING) && !o.failed, "the heap zone stayed: result %d", r);
    /* 3. the delete of a change: a failure is -1 and keeps the zone; the next delete takes it */
    atomic_store(&db_store_test_ren_delete_fail, 1);
    r = db_recon_delete("hepv", 6301, h2);
    CHECK_MSG(r == -1 && hepv_nonstore() == n0, "change delete: %d, %llu (were %llu)", r, (unsigned long long)hepv_nonstore(), (unsigned long long)n0);
    r = db_recon_delete("hepv", 6301, h2);
    CHECK_MSG(r == 1 && hepv_nonstore() == n0 - 1, "the next delete: %d, %llu (were %llu)", r, (unsigned long long)hepv_nonstore(), (unsigned long long)n0);
    /* 2b. heap to store once the delete works (a new heap zone first) */
    e.source_id = 6302; e.name = h1;
    CHECK(db_recon_begin("hepv", 1, true, why, sizeof(why)));
    CHECK(db_recon_entry(&e, &zid) == DBR_NEW);
    db_recon_end(true, 0, false, 0, NULL, 0, &o);
    e.name = "s2.hepv.test.";
    CHECK(db_recon_begin("hepv", 1, true, why, sizeof(why)));
    r = db_recon_entry(&e, &zid);
    db_recon_end(true, 0, false, 0, NULL, 0, &o);
    CHECK_MSG(r == DBR_NEW && !o.failed && hepv_nonstore() == n0 - 1, "heap to store: result %d, failed %d", r, o.failed);
}
static void recon_equivalence(store_t *st) {
    printf("  [A: entries in groups against entries one at a time]\n");
    const unsigned pool = 700;
    const int NR = 3;                                                    /* rounds: a first pass, then passes over what the first left (changes, renames, a sweep) */
    uint64_t K = 1;
    for (int round = 0; round < NR; round++) {
        const unsigned npass = round == 0 ? 2600 : 1800;
        gr_t *ent = malloc(sizeof(*ent) * npass);
        for (unsigned i = 0; i < npass; i++) gr_make(&ent[i], K++, pool);
        int *ra = malloc(sizeof(int) * npass), *rb = malloc(sizeof(int) * npass);
        uint32_t *za = malloc(sizeof(uint32_t) * npass), *zb = malloc(sizeof(uint32_t) * npass);
        char why[200];
        db_recon_status_t sa, sb;
        db_recon_end_t oa, ob;
        CHECK(db_recon_begin("grp", npass, true, why, sizeof(why)));
        unsigned off = 0;
        uint64_t rng = (uint64_t)round + 31;
        db_recon_entry_t *ee = malloc(sizeof(*ee) * npass);
        for (unsigned i = 0; i < npass; i++) ee[i] = ent[i].e;
        while (off < npass) {
            rng = mix64(rng);
            unsigned n = 1 + (unsigned)(rng % 190);
            if (n > npass - off) n = npass - off;
            db_recon_entry_n(ee + off, n, ra + off, za + off);
            off += n;
        }
        db_recon_end(true, 0, false, 0, NULL, 0, &oa);
        db_recon_status(&sa);
        CHECK(db_recon_begin("one", npass, true, why, sizeof(why)));
        for (unsigned i = 0; i < npass; i++) {
            zb[i] = STORE_NONE;
            rb[i] = db_recon_entry(&ee[i], &zb[i]);
        }
        db_recon_end(true, 0, false, 0, NULL, 0, &ob);
        db_recon_status(&sb);
        unsigned bad = 0;
        for (unsigned i = 0; i < npass; i++) {
            if (ra[i] != rb[i] || ((za[i] == STORE_NONE) != (zb[i] == STORE_NONE))) {
                if (bad++ < 5) printf("    entry %u (%s id %lld kind %d stamp %d/%llu): the group says %d, one at a time %d (zones %u / %u)\n", i, ent[i].name[0] == '.' ? "root" : ent[i].name, (long long)ee[i].source_id, ee[i].kind, ee[i].stamped, (unsigned long long)ee[i].gen, ra[i], rb[i], za[i], zb[i]);
            }
        }
        CHECK_MSG(bad == 0, "round %d: %u entries differ", round, bad);
        CHECK(sa.entries == sb.entries && sa.created == sb.created && sa.changed == sb.changed && sa.renamed == sb.renamed && sa.pending == sb.pending && sa.kept == sb.kept && sa.same == sb.same);
        CHECK(sa.entries == npass && sa.swept == sb.swept && sa.total == sb.total && sa.unlisted == sb.unlisted);
        CHECK(oa.swept == ob.swept && oa.held == ob.held && oa.failed == ob.failed && oa.total == ob.total && oa.unlisted == ob.unlisted && oa.deleted == ob.deleted);
        /* the zones of the two views at the end */
        const int va = store_view_id(st, "grp"), vb = store_view_id(st, "one");
        CHECK(va >= 0 && vb >= 0);
        enum { CAPZ = 2000 };
        static char na[CAPZ][130], nb[CAPZ][130];
        static uint8_t sta[CAPZ], stb[CAPZ];
        static uint16_t fa[CAPZ], fb[CAPZ];
        static uint64_t ga[CAPZ], gb[CAPZ];
        static int64_t ia[CAPZ], ib[CAPZ];
        int cna = 0, cnb = 0;
        recon_snapshot(st, va, na, &cna, sta, fa, ga, ia, CAPZ);
        recon_snapshot(st, vb, nb, &cnb, stb, fb, gb, ib, CAPZ);
        CHECK(cna == cnb && cna > 100);
        {                                                                    /* (the same names with the same records, by name) */
            char *pa[CAPZ], *pb[CAPZ];
            for (int i = 0; i < cna && i < CAPZ; i++) { pa[i] = na[i]; pb[i] = nb[i]; }
            qsort(pa, (size_t)cna, sizeof(char *), g_sort_names_cmp);
            qsort(pb, (size_t)cnb, sizeof(char *), g_sort_names_cmp);
            unsigned dn = 0;
            for (int i = 0; i < cna && i < cnb; i++) if (strcmp(pa[i], pb[i]) != 0) dn++;
            CHECK_MSG(dn == 0, "round %d: %u names differ between the views", round, dn);
            for (int i = 0; i < cna; i++) {
                int j = -1;
                for (int k = 0; k < cnb; k++) if (strcmp(na[i], nb[k]) == 0) { j = k; break; }
                if (j < 0 || sta[i] != stb[j] || fa[i] != fb[j] || ga[i] != gb[j] || ia[i] != ib[j]) { CHECK_MSG(false, "round %d: zone %s differs", round, na[i]); break; }
            }
        }
        printf("    round %d: %u entries: %llu new, %llu changed, %llu renamed, %llu pending, %llu kept, %llu same; the sweep %s (%llu of %llu), %d zones in each view\n", round, npass,
               (unsigned long long)sa.created, (unsigned long long)sa.changed, (unsigned long long)sa.renamed, (unsigned long long)sa.pending, (unsigned long long)sa.kept, (unsigned long long)sa.same,
               oa.swept ? "deleted" : "none", (unsigned long long)oa.deleted, (unsigned long long)oa.unlisted, cna);
        free(ent); free(ee); free(ra); free(rb); free(za); free(zb);
    }
    store_stats_t ss;
    store_read_lock();
    store_stats(st, &ss);
    store_read_unlock();
    CHECK(ss.group_records > 0 && ss.group_entries > ss.group_records);
    {
        store_check_report_t rep;
        CHECK(store_check(st, &rep) == 0);
    }
}

static _Atomic bool g_slow_hold;                                         /* the thread of the reconcile stays in the entry it is at */
static void slow_entry(void) {
    for (int i = 0; i < 60000 && atomic_load(&g_slow_hold); i++) usleep(1000);
    usleep(1000);
}
static bool st_text_has(const char *needle, int ms) {
    char *st = malloc(65536);
    bool found = false;
    for (int i = 0; i < ms / 10 && !found; i++) {
        if (db_ingest_status(NULL, NULL, st, 65536) > 0 && strstr(st, needle)) found = true;
        else usleep(10000);
    }
    free(st);
    return found;
}
static int64_t now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

static void gm_zones(pz_t *z, int first, int n, int64_t sid_base, const char *tag) {
    for (int i = 0; i < n; i++) {
        memset(&z[i], 0, sizeof(z[i]));
        z[i].sid = sid_base + first + i;
        snprintf(z[i].name, sizeof(z[i].name), "%s%d.test.", tag, first + i);
        z[i].kind = KDB_ZK_PRIMARY;
        z[i].stamped = true;
        z[i].gen = 1;
        z[i].time = 10;
    }
}

static int run_recon_thread(const char *dir) {
    printf("[0.7 M2: the reconcile thread and the group commit (phase 8)]\n");
    signal(SIGPIPE, SIG_IGN);                                            /* (a stream that the Backend closed after a protocol error) */
    char sdir[600];
    snprintf(sdir, sizeof(sdir), "%s/s", dir);
    static server_config_t cfg;
    char conf[2048];
    snprintf(conf, sizeof(conf),
             "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; store \"%s\"; store-mode map; "
             "store-threads 2; park-timeout 2000; }; };\n"
             "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n", sdir);
    CHECK(parse_named_conf(conf, &cfg) == 0);
    atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
    rebuild_zone_db_from_config(&cfg, false);
    char msg[400];
    CHECK(db_store_frontend_open(&cfg.database, false, (uid_t)-1, (gid_t)-1, msg, sizeof(msg)) && db_store_dir_fd() >= 0);
    CHECK(db_store_start(&cfg) && db_store_enabled());
    store_t *st = db_store_handle();
    CHECK(st != NULL);
    recon_equivalence(st);
    recon_lookup_in_pass(st);
    recon_status_during_pass();
    recon_un_sweep_fail();
    recon_rename_delete_fail(st);
    recon_heap_delete_fail();

    int a[2], f[2], cs[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, a) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, f) == 0 && socketpair(AF_UNIX, SOCK_SEQPACKET, 0, cs) == 0);
    int ends[3] = { a[1], f[1], cs[1] };
    for (int i = 0; i < 3; i++) fcntl(ends[i], F_SETFL, fcntl(ends[i], F_GETFL, 0) | O_NONBLOCK);
    park_register_worker(0, -1);
    CHECK(db_ingest_start(a[1], cs[1], f[1]));
    static ch_t mainc, fetchc;
    ch_init(&mainc, a[0], KDB_FROM_BACKEND);
    ch_init_fetch(&fetchc, f[0], KDB_FROM_BACKEND);
    kdb_enc_t e;
    kdb_enc_init(&e);
    kdb_msg_t m;
    memset(&g_wctx, 0, sizeof(g_wctx));
    g_query_bg_fetch = no_bg_fetch;
    g_query_bg_attach = no_bg_fetch;
    kdb_enc_begin(&e, KDB_T_HELLO);
    kdb_enc_u16(&e, 1, KDB_VERSION); kdb_enc_str(&e, 2, "test-loader"); kdb_enc_str(&e, 3, "sqlite3"); kdb_enc_u32(&e, 4, 4242); kdb_enc_u32(&e, 5, (KDB_FEAT_STORE | KDB_FEAT_LOOKUP) | KDB_FEAT_IMAGE); kdb_enc_u32(&e, 6, ZONE_IMAGE_VERSION);
    kdb_enc_end(&e);
    ch_send(a[0], &e);
    CHECK(ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_CONFIG && m.u.config.store_proto);
    CHECK(ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_DEBUG);
    db_recon_status_t rs;
    db_recon_status(&rs);
    CHECK(rs.recon_thread);                                              /* (the thread runs and reports) */

    /* -- B1. a pass of 3000 entries in two pages: the entries are recorded in groups, BATCH_RESULT has the counts */
    {
        static pz_t page[1500];
        db_recon_status_t r0;
        db_recon_status(&r0);
        p_batch_begin(a[0], &e, 1, KDB_BATCH_STARTUP, 0);
        p_manifest_begin(a[0], &e, 1, 3000, 5, true);
        gm_zones(page, 0, 1500, 3000000, "gm");
        p_manifest_page(a[0], &e, 1, 0, page, 1500);
        gm_zones(page, 1500, 1500, 3000000, "gm");
        p_manifest_page(a[0], &e, 1, 1, page, 1500);
        p_manifest_end(a[0], &e, 1, 3000, 0, 5, true);
        p_batch_end(a[0], &e, 1, 3000, 0);
        CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS) && m.u.batch_result.n_applied == 3000 && m.u.batch_result.n_rejected == 0 && m.u.batch_result.n_unchanged == 0);
        uint64_t kn, sd;
        store_counts(st, &kn, &sd);
        store_stats_t ss;
        store_read_lock();
        store_stats(st, &ss);
        store_read_unlock();
        db_recon_status_t r1;
        db_recon_status(&r1);
        const uint64_t g0 = r0.rt_group_entries;
        CHECK(!db_store_directory_wait());                               /* (the pass has ended: BATCH_RESULT is answered after it) */
        CHECK_MSG(r1.passes == r0.passes + 1 && r1.created - 0 == 3000 && r1.entries == 3000, "the pass: %llu entries, %llu new", (unsigned long long)r1.entries, (unsigned long long)r1.created);
        CHECK_MSG(r1.rt_group_entries - g0 >= 2900 && r1.rt_group_records - r0.rt_group_records <= 3000 / STORE_GROUP_MAX + 6, "group commit: %llu entries in %llu records", (unsigned long long)(r1.rt_group_entries - g0), (unsigned long long)(r1.rt_group_records - r0.rt_group_records));
        CHECK(r1.rt_entries >= 3000 && r1.rt_pages >= 2 && r1.rt_queued == 0 && r1.recon_thread);
        CHECK(kn >= 3000);
        printf("    the pass: %llu entries in %llu group records\n", (unsigned long long)(r1.rt_group_entries - g0), (unsigned long long)(r1.rt_group_records - r0.rt_group_records));
        (void)serve_fetches(&fetchc, f[0], &e, 300, 0, 0);               /* (the fill asks for the bodies: none in this test) */
    }

    /* -- B2. a slow pass: the thread that reads the stream goes on serving the fetch stream (a lookup is on the fetch stream while the pass stands at its first entry),
     *       and BATCH_RESULT is answered only when every entry is recorded: the counts are the whole pass's */
    {
        static pz_t page[10];
        uint64_t kn0, sd0, kn1, sd1;
        store_counts(st, &kn0, &sd0);
        db_recon_status_t r0;
        db_recon_status(&r0);                                              /* (the passes so far: the slow pass is the next one) */
        atomic_store(&g_slow_hold, true);                                  /* (the pass stands at its first entry until the lookup has come) */
        db_recon_test_entry_hook = slow_entry;                             /* (then a millisecond for every entry: 600 entries, 600 ms) */
        p_batch_begin(a[0], &e, 2, KDB_BATCH_FULL, 0);
        p_manifest_begin(a[0], &e, 2, 600, 6, true);
        for (int pg = 0; pg < 60; pg++) {
            gm_zones(page, pg * 10, 10, 4000000, "gs");
            p_manifest_page(a[0], &e, 2, (uint32_t)pg, page, 10);
        }
        p_manifest_end(a[0], &e, 2, 600, 0, 6, true);
        p_batch_end(a[0], &e, 2, 600, 0);
        uint64_t maxq = 0;
        db_recon_status_t r;
        for (int i = 0; i < 5000; i++) {
            db_recon_status(&r);
            if (r.rt_queued > maxq) maxq = r.rt_queued;
            if (r.rt_queued >= 4) break;
            usleep(2000);
        }
        CHECK_MSG(maxq >= 4, "pages wait for the thread (queued %llu)", (unsigned long long)maxq);
        drain_wakes();
        CHECK(db_ingest_lookup_ready());
        const int64_t t0 = now_us();
        CHECK(park_fetch_request(0, "default", "www.late8.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_LOOKUP));
        bool got_lookup = false;
        int n_fill = 0;
        while (!got_lookup && ch_next(&fetchc, &m, CH_WINDOW_MS)) {             /* (the fill may ask for bodies of the slow pass's zones first: those get "no body", as serve_fetches() does) */
            if (m.type != KDB_T_FETCH_REQ) continue;
            if (m.u.fetch_req.mode == KDB_FETCH_LOOKUP && strcmp(m.u.fetch_req.name, "www.late8.test.") == 0) { got_lookup = true; break; }
            kdb_enc_begin(&e, KDB_T_ZONE_FAILED);
            kdb_enc_u16(&e, 1, m.u.fetch_req.view); kdb_enc_name(&e, 2, m.u.fetch_req.name); kdb_enc_i64(&e, 3, m.u.fetch_req.source_id); kdb_enc_str(&e, 4, "no body in the test"); kdb_enc_u64(&e, 5, m.u.fetch_req.request_id);
            kdb_enc_end(&e);
            ch_send(f[0], &e);
            n_fill++;
        }
        CHECK_MSG(got_lookup, "the lookup request was not on the fetch stream (%d other requests)", n_fill);
        const int64_t dt = now_us() - t0;
        db_recon_status(&r);
        CHECK_MSG(r.active ? r.entries < 600 : r.passes == r0.passes, "the pass was over when the lookup request came (%llu entries, %llu passes, %llu before)", (unsigned long long)r.entries, (unsigned long long)r.passes, (unsigned long long)r0.passes);   /* (the request did not wait for the pass: the pass runs, or the thread has not begun it while its pages wait) */
        atomic_store(&g_slow_hold, false);
        printf("    the request of a lookup was on the fetch stream %lld us after it was made, with %llu pages of the slow pass waiting\n", (long long)dt, (unsigned long long)maxq);
        {
            kdb_enc_begin(&e, KDB_T_LOOKUP_RESULT);
            kdb_enc_u64(&e, 1, m.u.fetch_req.request_id); kdb_enc_u16(&e, 2, 0); kdb_enc_u8(&e, 3, 0);
            kdb_enc_end(&e);
            ch_send(f[0], &e);
        }
        CHECK(p_result(&mainc, &m, ANSWER_WAIT_MS) && m.u.batch_result.n_applied == 600 && m.u.batch_result.n_rejected == 0);
        store_counts(st, &kn1, &sd1);
        CHECK_MSG(kn1 - kn0 == 600, "BATCH_RESULT came with %llu of the 600 entries recorded", (unsigned long long)(kn1 - kn0));
        db_recon_status(&r);
        CHECK(!r.active && r.entries == 600 && r.rt_full_stops > 0 && r.rt_queued == 0);
        printf("    the stream thread stopped reading %llu times because the ring was full\n", (unsigned long long)r.rt_full_stops);
        db_recon_test_entry_hook = NULL;
        (void)serve_fetches(&fetchc, f[0], &e, 300, 0, 0);
    }

    /* -- B3. a loader that is hostile: a page that is not the next one ends the stream, the entries before it were recorded, the ones after it are not; the pass sweeps nothing */
    {
        static pz_t page[8];
        uint64_t kn0, sd0, kn1, sd1;
        store_counts(st, &kn0, &sd0);
        p_batch_begin(a[0], &e, 3, KDB_BATCH_FULL, 0);
        p_manifest_begin(a[0], &e, 3, 100, 7, true);
        gm_zones(page, 0, 8, 5000000, "gh");
        p_manifest_page(a[0], &e, 3, 0, page, 8);
        gm_zones(page, 8, 8, 5000000, "gh");
        p_manifest_page(a[0], &e, 3, 2, page, 8);                          /* (page 2 where page 1 is due) */
        gm_zones(page, 16, 8, 5000000, "gh");
        p_manifest_page(a[0], &e, 3, 1, page, 8);
        p_manifest_end(a[0], &e, 3, 24, 0, 7, true);
        p_batch_end(a[0], &e, 3, 24, 0);
        CHECK_MSG(st_text_has("last protocol error: MANIFEST: page 2, want 1", 5000), "the protocol error of the reconcile thread is logged and shown");
        CHECK(!ch_next(&mainc, &m, 300));                                    /* (the stream is closed: nothing answers) */
        for (int i = 0; i < 100; i++) { db_recon_status_t r; db_recon_status(&r); if (!r.active) break; usleep(10000); }
        store_counts(st, &kn1, &sd1);
        CHECK_MSG(kn1 - kn0 == 8, "the page before the bad one was recorded (%llu), none after it", (unsigned long long)(kn1 - kn0));
        db_recon_status_t r;
        db_recon_status(&r);
        CHECK(!r.active && r.swept == 0);                                    /* (the pass was cut off: nothing is swept) */
        store_zone_t z;
        CHECK(zrec(st, "gh3.test", &z));
        CHECK(!zrec(st, "gh9.test", &z) && !zrec(st, "gh17.test", &z));
    }

    /* -- C1. a new stream: a pass cut off in the middle (the stream is closed while pages wait in the ring), then a clean pass whose BATCH_RESULT has exactly its own counts (nothing of the stream that ended) */
    {
        int a2[2], f2[2];
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, a2) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, f2) == 0);
        hand_over(cs[0], a2[1], f2[1]);
        close(a[0]);
        close(f[0]);
        a[0] = a2[0];
        f[0] = f2[0];
        ch_init(&mainc, a[0], KDB_FROM_BACKEND);
        ch_init_fetch(&fetchc, f[0], KDB_FROM_BACKEND);
        kdb_enc_begin(&e, KDB_T_HELLO);
        kdb_enc_u16(&e, 1, KDB_VERSION); kdb_enc_str(&e, 2, "test-loader"); kdb_enc_str(&e, 3, "sqlite3"); kdb_enc_u32(&e, 4, 4242); kdb_enc_u32(&e, 5, (KDB_FEAT_STORE | KDB_FEAT_LOOKUP) | KDB_FEAT_IMAGE); kdb_enc_u32(&e, 6, ZONE_IMAGE_VERSION);
        kdb_enc_end(&e);
        ch_send(a[0], &e);
        CHECK(ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_CONFIG);
        CHECK(ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_DEBUG);
        static pz_t page[10];
        uint64_t kn0, sd0, kn1, sd1;
        store_counts(st, &kn0, &sd0);
        db_recon_test_entry_hook = slow_entry;
        p_batch_begin(a[0], &e, 4, KDB_BATCH_FULL, 0);
        p_manifest_begin(a[0], &e, 4, 400, 8, true);
        for (int pg = 0; pg < 40; pg++) {
            gm_zones(page, pg * 10, 10, 6000000, "gc");
            p_manifest_page(a[0], &e, 4, (uint32_t)pg, page, 10);
        }
        usleep(40000);
        close(a[0]);                                                         /* the loader dies: some pages are recorded, some wait in the ring, the rest is in the socket */
        a[0] = -1;
        int waited = 0;
        db_recon_status_t r;
        for (; waited < 600; waited++) {
            db_recon_status(&r);
            if (!r.active && r.rt_queued == 0) break;
            usleep(10000);
        }
        db_recon_test_entry_hook = NULL;
        store_counts(st, &kn1, &sd1);
        CHECK_MSG(!r.active && r.rt_queued == 0, "the pass that was cut off is forgotten (active %d, queued %llu)", r.active, (unsigned long long)r.rt_queued);
        CHECK_MSG(kn1 - kn0 < 400 && r.swept == 0, "part of the pass was recorded (%llu of 400) and nothing swept", (unsigned long long)(kn1 - kn0));
        /* the supervisor starts a new loader */
        int a3[2], f3[2];
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, a3) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, f3) == 0);
        hand_over(cs[0], a3[1], f3[1]);
        close(f[0]);
        a[0] = a3[0];
        f[0] = f3[0];
        ch_init(&mainc, a[0], KDB_FROM_BACKEND);
        ch_init_fetch(&fetchc, f[0], KDB_FROM_BACKEND);
        kdb_enc_begin(&e, KDB_T_HELLO);
        kdb_enc_u16(&e, 1, KDB_VERSION); kdb_enc_str(&e, 2, "test-loader"); kdb_enc_str(&e, 3, "sqlite3"); kdb_enc_u32(&e, 4, 4242); kdb_enc_u32(&e, 5, (KDB_FEAT_STORE | KDB_FEAT_LOOKUP) | KDB_FEAT_IMAGE); kdb_enc_u32(&e, 6, ZONE_IMAGE_VERSION);
        kdb_enc_end(&e);
        ch_send(a[0], &e);
        CHECK(ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_CONFIG);
        CHECK(ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_DEBUG);
        p_batch_begin(a[0], &e, 5, KDB_BATCH_FULL, 0);
        p_manifest_begin(a[0], &e, 5, 50, 9, true);
        gm_zones(page, 0, 10, 7000000, "gd");
        for (int pg = 0; pg < 5; pg++) {
            gm_zones(page, pg * 10, 10, 7000000, "gd");
            p_manifest_page(a[0], &e, 5, (uint32_t)pg, page, 10);
        }
        p_manifest_end(a[0], &e, 5, 50, 0, 9, true);
        p_batch_end(a[0], &e, 5, 50, 0);
        CHECK_MSG(p_result(&mainc, &m, ANSWER_WAIT_MS) && m.u.batch_result.n_applied == 50 && m.u.batch_result.n_unchanged == 0 && m.u.batch_result.n_rejected == 0 && m.u.batch_result.n_deleted == 0,
                  "the clean pass after the cut-off one: applied %u unchanged %u rejected %u deleted %u (the counts are its own)", m.u.batch_result.n_applied, m.u.batch_result.n_unchanged, m.u.batch_result.n_rejected, m.u.batch_result.n_deleted);
        /* a MANIFEST_END whose sum is not the sum of the pages ends the stream before the sweep (nothing is deleted) */
        p_batch_begin(a[0], &e, 6, KDB_BATCH_FULL, 0);
        p_manifest_begin(a[0], &e, 6, 10, 10, true);
        gm_zones(page, 0, 10, 7000000, "gd");
        p_manifest_page(a[0], &e, 6, 0, page, 10);
        p_manifest_end(a[0], &e, 6, 11, 0, 10, true);
        p_batch_end(a[0], &e, 6, 11, 0);
        CHECK_MSG(st_text_has("last protocol error: MANIFEST_END: n_entries differs from the entries of the pages", 5000), "a pass whose end has another sum ends the stream");
        for (int i = 0; i < 100; i++) { db_recon_status(&r); if (!r.active) break; usleep(10000); }
        store_zone_t z;
        CHECK(zrec(st, "gd49.test", &z));                                    /* (the sweep did not run: the zones the short pass did not list are still there) */
        CHECK(!r.active && r.swept == 0);
    }

    /* -- C2. the reconcile thread found a protocol error in a page and is idle again before the stream thread handles the next frame (the event that tells the stream thread is held off here): BATCH_END must not be
     *       handled (it would commit the pass), the stream is closed with the thread's reason, nothing after the bad page is recorded and no cursor is kept */
    {
        int a2[2], f2[2];
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, a2) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, f2) == 0);
        hand_over(cs[0], a2[1], f2[1]);
        close(a[0]);
        close(f[0]);
        a[0] = a2[0];
        f[0] = f2[0];
        ch_init(&mainc, a[0], KDB_FROM_BACKEND);
        ch_init_fetch(&fetchc, f[0], KDB_FROM_BACKEND);
        kdb_enc_begin(&e, KDB_T_HELLO);
        kdb_enc_u16(&e, 1, KDB_VERSION); kdb_enc_str(&e, 2, "test-loader"); kdb_enc_str(&e, 3, "sqlite3"); kdb_enc_u32(&e, 4, 4242); kdb_enc_u32(&e, 5, (KDB_FEAT_STORE | KDB_FEAT_LOOKUP) | KDB_FEAT_IMAGE); kdb_enc_u32(&e, 6, ZONE_IMAGE_VERSION);
        kdb_enc_end(&e);
        ch_send(a[0], &e);
        CHECK(ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_CONFIG);
        CHECK(ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_DEBUG);
        static pz_t page[10];
        uint64_t kn0, sd0, kn1, sd1;
        store_counts(st, &kn0, &sd0);
        atomic_store(&db_ingest_test_recon_poll_off, true);
        p_batch_begin(a[0], &e, 8, KDB_BATCH_FULL, 0);
        p_manifest_begin(a[0], &e, 8, 20, 12, true);
        gm_zones(page, 0, 10, 9000000, "gf");
        p_manifest_page(a[0], &e, 8, 1, page, 10);                           /* (page 1 where page 0 is due: the thread fails it) */
        usleep(150000);                                                       /* (the thread has failed the page and is idle: nothing else is posted yet) */
        db_recon_status_t r2;
        db_recon_status(&r2);
        CHECK(r2.rt_queued == 0);
        p_manifest_end(a[0], &e, 8, 10, 0, 12, true);
        p_batch_end(a[0], &e, 8, 10, 0);
        CHECK_MSG(st_text_has("last protocol error: MANIFEST: page 1, want 0", 5000), "the stream thread took the thread's protocol error before it handled the next frame");
        CHECK(!ch_next(&mainc, &m, 300));                                    /* (no BATCH_RESULT: the pass was not committed) */
        atomic_store(&db_ingest_test_recon_poll_off, false);
        for (int i = 0; i < 100; i++) { db_recon_status(&r2); if (!r2.active) break; usleep(10000); }
        store_counts(st, &kn1, &sd1);
        CHECK_MSG(kn1 == kn0, "nothing of the bad pass was recorded (%llu)", (unsigned long long)(kn1 - kn0));
        CHECK(!r2.active && r2.swept == 0);
    }
    db_recon_status(&rs);
    printf("  (the reconcile thread: %llu entries in %llu pages)\n", (unsigned long long)rs.rt_entries, (unsigned long long)rs.rt_pages);
    printf("%d checks, %d failed\n", g_checks, g_failed);
    return g_failed ? 1 : 0;
}


/* a part of the test in a process of its own: a part that ends without its "checks" line (a signal, an exit from a thread) says how it ended */
static int run_part(const char *cmd) {
    const int rc = system(cmd);
    if (rc == -1) printf("  [FAIL] %s: system() failed\n", cmd);
    else if (WIFSIGNALED(rc)) printf("  [FAIL] %s: killed by signal %d\n", cmd, WTERMSIG(rc));
    else if (WIFEXITED(rc) && WEXITSTATUS(rc) != 0) printf("  [FAIL] %s: exit status %d\n", cmd, WEXITSTATUS(rc));
    return rc;
}

/* 0.7: a full store and the room that comes back.  The free space is the test's (store_test_fs_free) and the journal's band a reserve (store_test_jr_floor): an image is refused below two reserves
 * free.  A put then keeps its zone without an image (KNOWN) and the store is degraded; the server's ticker (db_store) runs store_tick() every second.  While the free space is above a reserve and a
 * half (the end of the degraded state before) but below what a put needs, the state stays and the room_again hook is not called; when the room is back the tick ends the state and calls the hook once
 * (store.space.room_again, the reconcile's wanted flag: the ingest thread's scan of the wanted bodies starts again).  Twice, for two ends of the state. */
static _Atomic int64_t g_room_free = -1;
static int64_t room_fs_free(void) { return atomic_load(&g_room_free); }
static bool room_wait(store_t *st, uint64_t want, int ms) {
    store_stats_t ss;
    for (int t = 0; t < ms / 50; t++) {
        store_stats(st, &ss);
        if (ss.room_again >= want) return true;
        usleep(50000);
    }
    store_stats(st, &ss);
    return ss.room_again >= want;
}
static int run_room(const char *dir) {
    printf("[a full store: the room that comes back starts the fetch of the zones kept without an image]\n");
    atomic_store(&db_store_test_no_early_bulk, true);
    char sdir[600];
    snprintf(sdir, sizeof(sdir), "%s/s", dir);
    static server_config_t cfg;
    char conf[2048];
    snprintf(conf, sizeof(conf),
             "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; store \"%s\"; store-mode map; "
             "store-segment-size 1m; }; };\n"
             "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n", sdir);
    CHECK(parse_named_conf(conf, &cfg) == 0);
    atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
    rebuild_zone_db_from_config(&cfg, false);
    char msg[400];
    CHECK(db_store_frontend_open(&cfg.database, false, (uid_t)-1, (gid_t)-1, msg, sizeof(msg)) && db_store_dir_fd() >= 0);
    store_test_fs_free = room_fs_free;                                   /* (set before the ticker runs, and left: -1 asks the file system; the hook is a plain pointer) */
    CHECK(db_store_start(&cfg) && db_store_enabled());
    store_t *st = db_store_handle();
    CHECK(st != NULL);
    if (!st) return 1;
    const int vid = store_view_add(st, "default");
    CHECK(vid >= 0);
    store_stats_t ss;
    store_stats(st, &ss);
    const int64_t R = (int64_t)ss.reserve_bytes;
    CHECK(R > 0 && ss.room_again == 0 && ss.space_level == 0);
    (void)db_recon_wanted_take();
    static uint8_t img[4096];
    memset(img, 0x5a, sizeof(img));
    for (int round = 1; round <= 2; round++) {
        /* full: 1.75 reserves free, two are needed (the reserve and the journal's band) */
        atomic_store(&store_test_jr_floor, R);
        atomic_store(&g_room_free, R + R * 3 / 4);
        CHECK(store_checkpoint(st) == 0);                             /* (the free space is read at the checkpoint) */
        char zn[32];
        snprintf(zn, sizeof(zn), "room%d.test", round);
        store_meta_t m;
        memset(&m, 0, sizeof(m));
        m.source_id = 7000 + round;
        m.source = (uint16_t)vid;
        m.serial = 1;
        m.stamp_gen = 1;
        m.stamp_time = 100 + (uint64_t)round;
        memset(m.digest, round, sizeof(m.digest));
        uint32_t zid = STORE_NONE;
        CHECK(store_put(st, (uint16_t)vid, zn, strlen(zn), &m, img, sizeof(img), &zid) == 0);
        store_zone_t zi;
        CHECK(zid != STORE_NONE && store_zone_get(st, zid, &zi) == 0 && zi.state == STORE_STATE_KNOWN);      /* (kept without an image) */
        store_stats(st, &ss);
        CHECK(ss.space_level == 2 && (ss.state & STORE_ST_DEGRADED_NOSPC) && ss.degraded_puts == (uint64_t)round);
        /* the ticks while it is full: above a reserve and a half (the old end of the state) and more than before, still below what an image needs: degraded, no call */
        atomic_store(&g_room_free, R * 2);
        CHECK(!room_wait(st, (uint64_t)round, 2500));
        store_stats(st, &ss);
        CHECK_MSG(ss.space_level == 2 && (ss.state & STORE_ST_DEGRADED_NOSPC) && ss.room_again == (uint64_t)round - 1, "round %d: level %u, state %#x, room_again %" PRIu64, round, ss.space_level, ss.state,
                  ss.room_again);
        CHECK(!db_recon_wanted_take());
        /* the room is back: the next tick ends the state and calls the hook, once */
        atomic_store(&g_room_free, R * 8);
        CHECK(room_wait(st, (uint64_t)round, 5000));
        usleep(2500000);                                                 /* (more ticks: no second call) */
        store_stats(st, &ss);
        CHECK_MSG(ss.room_again == (uint64_t)round && ss.space_level == 0 && !(ss.state & STORE_ST_DEGRADED_NOSPC) && ss.degraded_since_unix == 0,
                  "round %d: room_again %" PRIu64 ", level %u, state %#x", round, ss.room_again, ss.space_level, ss.state);
        CHECK(db_recon_wanted_take());                                   /* (the reconcile's flag: the ingest thread's event takes it and calls bulk_kick()) */
        CHECK(!db_recon_wanted_take());
        CHECK(store_zone_get(st, zid, &zi) == 0 && zi.state == STORE_STATE_KNOWN);      /* (no loader here: the zone waits for its fetch) */
    }
    atomic_store(&g_room_free, -1);
    atomic_store(&store_test_jr_floor, -1);
    printf("%d checks, %d failed\n", g_checks, g_failed);
    return g_failed ? 1 : 0;
}

/* 0.7, the unlogged first fill cut off by a crash (proto9..proto11): the start drops the loader's cursor of every view the store holds, the configured one and one that is not configured; a
 * drop that fails keeps the marker (store_bulk_cut()) for the next start, which drops them.  Phase 0: the fill and a bulk checkpoint, then SIGKILL; 1: the start, every set_cursor fails; 2: the start */
static int bc_fault(const char *op, uint32_t zid) { (void)zid; return strcmp(op, "set_cursor") == 0 ? -EIO : 0; }
static bool bc_cursor(store_t *st, const char *view, size_t *hl) {
    const int vid = store_view_id(st, view);
    bool valid = false;
    uint64_t cur = 0;
    uint8_t id[STORE_IDENT_MAX];
    return vid >= 0 && store_get_cursor(st, (uint16_t)vid, &valid, &cur, id, hl) == 0 && valid;
}
static int run_bulkcut(int phase, const char *dir) {
    printf("[the cursors after a cut-off unlogged fill (phase %d)]\n", phase);
    if (phase == 0) {                                                    /* (the fill is cut off: a child of this process is killed in it) */
        fflush(stdout);
        const pid_t pid = fork();
        if (pid > 0) {
            int status = 0;
            CHECK(waitpid(pid, &status, 0) == pid && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
            printf("%d checks, %d failed\n", g_checks, g_failed);
            return g_failed ? 1 : 0;
        }
        if (pid < 0) return 1;
    }
    pace_start();
    char sdir[600];
    snprintf(sdir, sizeof(sdir), "%s/s", dir);
    static server_config_t cfg;
    char conf[2048];
    snprintf(conf, sizeof(conf),
             "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; store \"%s\"; store-mode map; "
             "store-threads 2; }; };\n"
             "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n", sdir);
    CHECK(parse_named_conf(conf, &cfg) == 0);
    atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
    rebuild_zone_db_from_config(&cfg, false);
    char msg[400];
    CHECK(db_store_frontend_open(&cfg.database, false, (uid_t)-1, (gid_t)-1, msg, sizeof(msg)) && db_store_dir_fd() >= 0);
    if (phase == 1) store_test_write_fault = bc_fault;
    CHECK(db_store_start(&cfg) && db_store_enabled());
    store_test_write_fault = NULL;
    store_t *st = db_store_handle();
    CHECK(st != NULL);
    if (!st) return 1;
    size_t hl = 0;
    if (phase == 0) {
        const int gv = store_view_add(st, "gone");                       /* (a view of an earlier configuration) */
        CHECK(gv >= 0);
        const int dv = store_view_id(st, "default");
        uint8_t id[16];
        size_t il = 0;
        bool valid = false;
        uint64_t cur = 0;
        CHECK(dv >= 0 && store_get_cursor(st, (uint16_t)dv, &valid, &cur, id, &il) == 0 && il == 8);    /* (the configuration's part only: a first fill) */
        memcpy(id + 8, "L1", 2);
        CHECK(store_set_cursor(st, (uint16_t)dv, 5, id, 10) == 0);
        memcpy(id, "cfg-gone", 8);
        CHECK(store_set_cursor(st, (uint16_t)gv, 6, id, 10) == 0);
        CHECK(store_bulk_begin(st) == 0);
        CHECK(store_checkpoint(st) == 0);                               /* (a bulk checkpoint: the cursors are in its superblock) */
        fflush(stdout);
        if (g_failed) return 1;
        kill(getpid(), SIGKILL);
    }
    if (phase == 1) {
        CHECK(store_bulk_cut(st));                                       /* (the drops failed: the marker stays) */
        CHECK(bc_cursor(st, "default", &hl) && hl == 10);
        CHECK(bc_cursor(st, "gone", &hl) && hl == 10);
    } else {
        CHECK(!store_bulk_cut(st));
        CHECK(bc_cursor(st, "default", &hl) && hl == 8);                 /* (dropped: the configuration's part stays) */
        CHECK(bc_cursor(st, "gone", &hl) && hl == 8);                    /* (a view that is not configured: dropped too) */
    }
    printf("%d checks, %d failed\n", g_checks, g_failed);
    return g_failed ? 1 : 0;
}

/* 0.7 first-fill latency: the unlogged first fill is begun when the store opens empty for a database, before any query (bulk_begin_early()).  Phase 0: the start begins it; a lookup records a
 * zone in it (as the queries of the first seconds do); SIGKILL.  Phase 1: the start finds the fill cut off; the zone of the lookup is gone (it is looked up again), the store checks clean, the
 * fill goes on, and since no pass begins (no loader) it is given up after the bound (shortened here) and the store keeps its journal. */
extern _Atomic int64_t db_store_test_bulk_early_max_ms;
static int run_bulkearly(int phase, const char *dir) {
    printf("[the unlogged first fill begun at the start (phase %d)]\n", phase);
    if (phase == 0) {
        fflush(stdout);
        const pid_t pid = fork();
        if (pid > 0) {
            int status = 0;
            CHECK(waitpid(pid, &status, 0) == pid && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
            printf("%d checks, %d failed\n", g_checks, g_failed);
            return g_failed ? 1 : 0;
        }
        if (pid < 0) return 1;
    }
    pace_start();
    char sdir[600];
    snprintf(sdir, sizeof(sdir), "%s/s", dir);
    static server_config_t cfg;
    char conf[2048];
    snprintf(conf, sizeof(conf),
             "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; store \"%s\"; store-mode copy; "
             "store-threads 2; }; };\n"
             "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n", sdir);
    CHECK(parse_named_conf(conf, &cfg) == 0);
    atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
    rebuild_zone_db_from_config(&cfg, false);
    char msg[400];
    CHECK(db_store_frontend_open(&cfg.database, false, (uid_t)-1, (gid_t)-1, msg, sizeof(msg)) && db_store_dir_fd() >= 0);
    if (phase == 1) atomic_store(&db_store_test_bulk_early_max_ms, 300);
    CHECK(db_store_start(&cfg) && db_store_enabled());
    store_t *st = db_store_handle();
    CHECK(st != NULL);
    if (!st) return 1;
    db_recon_entry_t e;
    memset(&e, 0, sizeof(e));
    e.source_id = 7001; e.name = "early.lk.test."; e.kind = KDB_ZK_PRIMARY; e.stamped = true; e.gen = 1; e.time = 10;
    uint32_t zid = STORE_NONE;
    dbdir_rec_t rec;
    if (phase == 0) {
        CHECK_MSG(store_bulk(st) == 1, "the fill is begun at the start: store_bulk %d", store_bulk(st));
        CHECK(db_recon_lookup("default", &e, &zid) == DBR_NEW && zid != STORE_NONE);
        CHECK(dbdir()->rec_get("default", "early.lk.test.", &rec) && rec.state == STORE_STATE_KNOWN);
        fflush(stdout);
        if (g_failed) return 1;
        kill(getpid(), SIGKILL);
    }
    CHECK(store_bulk_cut(st) || !dbdir()->rec_get("default", "early.lk.test.", &rec));      /* (the store went back to the checkpoint that began the fill) */
    CHECK_MSG(!dbdir()->rec_get("default", "early.lk.test.", &rec), "the zone of the lookup was unlogged: gone after the crash, looked up again");
    {
        store_check_report_t rep;
        CHECK(store_check(st, &rep) == 0);
    }
    CHECK(store_bulk(st) == 1);                                          /* (the fill goes on) */
    for (int i = 0; i < 400 && store_bulk(st) != 0; i++) usleep(10000);    /* (no pass begins: given up after the bound, at a tick of the ticker) */
    CHECK_MSG(store_bulk(st) == 0, "the fill with no pass is given up: store_bulk %d", store_bulk(st));
    CHECK(db_recon_lookup("default", &e, &zid) == DBR_NEW && zid != STORE_NONE);   /* (logged now) */
    {
        store_check_report_t rep;
        CHECK(store_check(st, &rep) == 0);
    }
    printf("%d checks, %d failed\n", g_checks, g_failed);
    return g_failed ? 1 : 0;
}

static int proto_main(const char *self) {
    char dir[600];
    const char *tmp = getenv("TMPDIR");
    snprintf(dir, sizeof(dir), "%s/test_db_store_proto.XXXXXX", tmp && *tmp ? tmp : "/tmp");
    if (!mkdtemp(dir)) { perror("mkdtemp"); return 1; }
    int bad = 0;
    for (int phase = 0; phase < 14; phase++) {
        char cmd[900];
        snprintf(cmd, sizeof(cmd), "%s proto%d %s", self, phase, dir);
        if (run_part(cmd) != 0) bad++;
        if (phase == 0 || phase == 2 || phase == 3 || phase == 5 || phase == 6 || phase == 7 || phase == 8 || phase == 11 || phase == 12) {                   /* (phase 0 is the legacy loader on an empty store, phase 3 the fixes of the review, phase 4 the settings: the next phases start on a new store; phase 5 follows phase 4 on its store; phase 12, signer-wait, starts on a new store too, and so does phase 13 (store-mode copy)) */
            char rm[700];
            snprintf(rm, sizeof(rm), "rm -rf %s/s", dir);
            (void)!system(rm);
        }
    }
    char rm[700];
    snprintf(rm, sizeof(rm), "rm -rf %s", dir);
    (void)!system(rm);
    return bad ? 1 : 0;
}

/* 0.7 plan A C1: the time the fill's limit is below its maximum (store.ingest.fill_throttled_ms) and the part with a checkpoint as the only reason (.fill_throttled_ck_ms).  Run in the
 * parent before any ingest thread: the counters are the real ones and nothing else adds to them.  Times in ns, from 1 s on. */
extern void db_ingest_test_fill_thr(bool tick, bool waits, bool backlog, bool ck, int64_t now_ns);
static void fill_thr_tests(void) {
    const int64_t S = 1000000000LL, MS = 1000000LL;
    store_lookup_t k = lk_stats();
    CHECK(k.fill_throttled_ms == 0 && k.fill_throttled_ck_ms == 0);
    db_ingest_test_fill_thr(false, false, false, false, 1 * S);          /* (not held: nothing waits, no backlog, no checkpoint) */
    db_ingest_test_fill_thr(true, false, false, false, 11 * S);          /* (a window tick with no hold) */
    db_ingest_test_fill_thr(false, false, false, false, 12 * S);
    k = lk_stats();
    CHECK(k.fill_throttled_ms == 0 && k.fill_throttled_ck_ms == 0);      /* (stays 0 while the fill is not held) */
    db_ingest_test_fill_thr(false, false, false, true, 20 * S);          /* a checkpoint alone holds it ... */
    db_ingest_test_fill_thr(true, false, false, false, 20 * S + 500 * MS);   /* ... the window tick adds the open hold */
    k = lk_stats();
    CHECK(k.fill_throttled_ms == 500 && k.fill_throttled_ck_ms == 500);
    db_ingest_test_fill_thr(false, false, false, true, 21 * S);          /* (no change of reason: nothing added) */
    k = lk_stats();
    CHECK(k.fill_throttled_ms == 500 && k.fill_throttled_ck_ms == 500);
    db_ingest_test_fill_thr(false, false, false, false, 22 * S);         /* the hold ends: 2 s, all of it the checkpoint's */
    k = lk_stats();
    CHECK(k.fill_throttled_ms == 2000 && k.fill_throttled_ck_ms == 2000);
    db_ingest_test_fill_thr(false, true, false, true, 30 * S);           /* a query waits (with a checkpoint): held, not by the checkpoint alone */
    db_ingest_test_fill_thr(false, false, true, true, 31 * S);           /* an attach backlog (and the checkpoint): still another reason */
    db_ingest_test_fill_thr(false, false, false, true, 32 * S);          /* the checkpoint alone from here */
    db_ingest_test_fill_thr(false, false, false, false, 32 * S + 300 * MS);
    k = lk_stats();
    CHECK(k.fill_throttled_ms == 4300 && k.fill_throttled_ck_ms == 2300);
    for (int i = 0; i < 4; i++) {                                         /* short holds add up in ns: 4 x 0.4 ms is 1 ms more, not 0 */
        db_ingest_test_fill_thr(false, true, false, false, 40 * S + i * MS);
        db_ingest_test_fill_thr(false, false, false, false, 40 * S + i * MS + 400000);
    }
    db_ingest_test_fill_thr(true, false, false, false, 50 * S);          /* (a tick after the holds: nothing open) */
    k = lk_stats();
    CHECK(k.fill_throttled_ms == 4301 && k.fill_throttled_ck_ms == 2300);
    /* the real ingest paths (an ing_t of the hook's, the clock of the thread): a checkpoint hold of 1 s ends when the fill enters its retry wait (bulk_take() then asks for no limit: a
     * window tick after it adds nothing), and becomes a hold for the queries when one waits (fetch_issue() takes no body of the fill then, so it does not ask either) */
    extern int db_ingest_test_fill_thr_ev(int ev, int64_t held_ns);
    extern int64_t db_ingest_test_kick_pause(void);
    CHECK_MSG(db_ingest_test_kick_pause() == 0, "a change does not end the pause of a round with failures: %lld ms are left", (long long)db_ingest_test_kick_pause());
    store_lookup_t k0 = lk_stats();
    CHECK(db_ingest_test_fill_thr_ev(0, S) == 0);                        /* (the hold is closed: reason 0) */
    k = lk_stats();
    CHECK(k.fill_throttled_ck_ms - k0.fill_throttled_ck_ms >= 1000 && k.fill_throttled_ck_ms - k0.fill_throttled_ck_ms < 1500);
    CHECK(k.fill_throttled_ms - k0.fill_throttled_ms <= k.fill_throttled_ck_ms - k0.fill_throttled_ck_ms + 1 && k.fill_throttled_ms - k0.fill_throttled_ms + 1 >= k.fill_throttled_ck_ms - k0.fill_throttled_ck_ms);   /* (the same time, to the ms each counter rounds down to) */
    k0 = k;
    CHECK(db_ingest_test_fill_thr_ev(1, S) == 2);                        /* (FILL_THR_OTHER: held for the queries from now on) */
    k = lk_stats();
    CHECK(k.fill_throttled_ck_ms - k0.fill_throttled_ck_ms >= 1000 && k.fill_throttled_ck_ms - k0.fill_throttled_ck_ms < 1500);   /* (the second the checkpoint alone held it) */
}

/* ---------------------------------------------------------------- M1: the lock file of the directory */
/* The directory belongs to the user the server runs as, so that user can put anything under the name "lock" before the start.  Run as root, the start is privileged: it must not
 * give a file of root's to the run user (a hard link), wait for a FIFO, follow a link, or trust a file of another user; run by a user, the same files are refused or replaced.
 * The file the link names is never touched, and the lock file in the end is a plain file with one name that belongs to the user the server runs as. */
static bool same_file(const struct stat *a, const struct stat *b) { return a->st_ino == b->st_ino && a->st_dev == b->st_dev; }
static int lock_tests(void) {
    printf("[the lock file of the store directory]\n");
    char base[] = "/tmp/test_db_store_lock.XXXXXX";
    if (!mkdtemp(base)) { perror("mkdtemp"); return 1; }
    const bool root = geteuid() == 0;
    const uid_t run_uid = root ? 65534 : (uid_t)-1;
    const gid_t run_gid = root ? 65534 : (gid_t)-1;
    char victim[700], sdir[700], lock[800], msg[1024];
    snprintf(victim, sizeof(victim), "%s/victim", base);
    snprintf(sdir, sizeof(sdir), "%s/s", base);
    snprintf(lock, sizeof(lock), "%s/lock", sdir);
    database_config_t db;
    memset(&db, 0, sizeof(db));
    db.enabled = true;
    db.store_dir = sdir;
    for (int kase = 0; kase < 5; kase++) {
        char cmd[800];
        snprintf(cmd, sizeof(cmd), "rm -rf %s %s", sdir, victim);
        (void)!system(cmd);
        int vfd = open(victim, O_CREAT | O_WRONLY | O_TRUNC, 0600);
        CHECK(vfd >= 0 && write(vfd, "secret", 6) == 6);
        if (vfd >= 0) close(vfd);
        CHECK(mkdir(sdir, 0700) == 0);
        struct stat v0, l0;
        memset(&l0, 0, sizeof(l0));
        CHECK(stat(victim, &v0) == 0);
        const char *what = "";
        switch (kase) {
        case 0: what = "a hard link to another file (its owner is not changed, the name is replaced)"; CHECK(link(victim, lock) == 0); break;
        case 1: what = "a FIFO"; CHECK(mkfifo(lock, 0600) == 0); break;
        case 2: what = "a symbolic link"; CHECK(symlink(victim, lock) == 0); break;
        case 3: what = "a plain file (kept)"; { int fd = open(lock, O_CREAT | O_RDWR, 0600); CHECK(fd >= 0); if (fd >= 0) close(fd); } CHECK(stat(lock, &l0) == 0); break;
        case 4: what = "a file of another user"; if (root) { int fd = open(lock, O_CREAT | O_RDWR, 0600); CHECK(fd >= 0); if (fd >= 0) close(fd); CHECK(chown(lock, 12345, 12345) == 0); } else { what = "nothing"; } break;
        }
        printf("  %s\n", what);
        alarm(30);                                                           /* (a FIFO that is opened the wrong way blocks for ever: the alarm ends the test) */
        bool ok = db_store_frontend_open(&db, root, run_uid, run_gid, msg, sizeof(msg));
        alarm(0);
        CHECK(ok && db_store_dir_fd() >= 0);
        struct stat v1, l1;
        CHECK(stat(victim, &v1) == 0 && v1.st_uid == v0.st_uid && v1.st_gid == v0.st_gid && (v1.st_mode & 07777) == (v0.st_mode & 07777) && v1.st_size == 6 && v1.st_nlink == 1);
        CHECK(lstat(lock, &l1) == 0 && S_ISREG(l1.st_mode) && l1.st_nlink == 1 && !same_file(&l1, &v1));
        CHECK(l1.st_uid == (root ? run_uid : geteuid()));
        if (kase == 3) CHECK(same_file(&l0, &l1));                           /* a lock file that is fine is kept, not made again */
        db_store_frontend_close();
    }
    /* KARIDNS_NO_DEFAULT_STORE=1 (the test hook of tests/lib_proc.sh): no store in the default directory, whether or not /var/db/karidns exists; a named store is opened */
    {
        printf("  KARIDNS_NO_DEFAULT_STORE=1\n");
        const char *old = getenv("KARIDNS_NO_DEFAULT_STORE");
        char *keep = old ? strdup(old) : NULL;
        setenv("KARIDNS_NO_DEFAULT_STORE", "1", 1);
        database_config_t d0;
        memset(&d0, 0, sizeof(d0));
        d0.enabled = true;
        bool dflt = false;
        CHECK(db_store_dir_of(&d0, &dflt) != NULL && dflt);
        CHECK(db_store_frontend_open(&d0, false, (uid_t)-1, (gid_t)-1, msg, sizeof(msg)) && db_store_dir_fd() < 0 && strstr(msg, "KARIDNS_NO_DEFAULT_STORE=1") != NULL);
        CHECK(db_store_frontend_open(&db, root, run_uid, run_gid, msg, sizeof(msg)) && db_store_dir_fd() >= 0);   /* (as the loop above: as root the directory is the run user's) */
        db_store_frontend_close();
        if (keep) { setenv("KARIDNS_NO_DEFAULT_STORE", keep, 1); free(keep); } else unsetenv("KARIDNS_NO_DEFAULT_STORE");
    }
    /* audit L12: the parent of the default store directory (/var/db/karidns/store needs /var/db/karidns), here under the test's directory: a start as root makes it (0755, as the
     * package does) when its own parent exists; otherwise the store is off and the line is a WARNING that names the path and the fix */
    {
        printf("  the parent of the default store directory (audit L12)\n");
        char dpath[800], dpar[800], deep[800], par[PATH_MAX], fpath[800];
        snprintf(dpar, sizeof(dpar), "%s/vardb/karidns", base);
        snprintf(dpath, sizeof(dpath), "%s/store", dpar);
        snprintf(deep, sizeof(deep), "%s/no/such/karidns/store", base);
        char vardb[800];
        snprintf(vardb, sizeof(vardb), "%s/vardb", base);
        CHECK(mkdir(vardb, 0755) == 0);
        /* the decision */
        CHECK(db_store_default_parent(dpath, false, par, sizeof(par)) == DB_SDP_MISSING && strcmp(par, dpar) == 0);
        CHECK(db_store_default_parent(dpath, true, par, sizeof(par)) == DB_SDP_MAKE);
        CHECK(db_store_default_parent(deep, true, par, sizeof(par)) == DB_SDP_MISSING);           /* (one level only) */
        /* not root: nothing is made, WARNING with the path and the fix */
        int level = -1;
        msg[0] = '\0';
        CHECK(!db_store_default_prepare(dpath, false, msg, sizeof(msg), &level) && level == LOG_WARNING);
        CHECK(strstr(msg, "the zone store is off") && strstr(msg, dpath) && strstr(msg, dpar) && strstr(msg, "a start as root") && strstr(msg, "install -d -o root -m 0755") &&
              strstr(msg, "store \"<directory>\";"));
        struct stat sb;
        CHECK(stat(dpar, &sb) != 0 && errno == ENOENT);
        /* "root" (the test's directory is ours, so the mkdir works without root): made, mode 0755 whatever the umask, NOTICE */
        mode_t um = umask(077);
        level = -1;
        CHECK(db_store_default_prepare(dpath, true, msg, sizeof(msg), &level) && level == LOG_NOTICE && strstr(msg, "made ") && strstr(msg, dpar));
        umask(um);
        CHECK(stat(dpar, &sb) == 0 && S_ISDIR(sb.st_mode) && (sb.st_mode & 07777) == 0755);
        /* it exists now: nothing to say, the level is left alone */
        level = -1;
        msg[0] = '\0';
        CHECK(db_store_default_prepare(dpath, true, msg, sizeof(msg), &level) && level == -1 && msg[0] == '\0');
        CHECK(db_store_default_parent(dpath, false, par, sizeof(par)) == DB_SDP_EXISTS);
        /* its own parent is missing: cannot be made, WARNING */
        level = -1;
        CHECK(!db_store_default_prepare(deep, true, msg, sizeof(msg), &level) && level == LOG_WARNING && strstr(msg, "nor does its parent"));
        /* a file in its place: never replaced, WARNING */
        snprintf(fpath, sizeof(fpath), "%s/file/store", base);
        char fpar[800];
        snprintf(fpar, sizeof(fpar), "%s/file", base);
        int ffd = open(fpar, O_CREAT | O_WRONLY, 0600);
        CHECK(ffd >= 0);
        if (ffd >= 0) close(ffd);
        level = -1;
        CHECK(!db_store_default_prepare(fpath, true, msg, sizeof(msg), &level) && level == LOG_WARNING && strstr(msg, "is not a directory"));
        CHECK(stat(fpar, &sb) == 0 && S_ISREG(sb.st_mode));
    }
    char cmd[800];
    snprintf(cmd, sizeof(cmd), "rm -rf %s", base);
    (void)!system(cmd);
    return 0;
}

/* ---------------------------------------------------------------- S5: what an attached zone costs in the heap */
/* `test_db_store heap [zones] [map|copy]`: install N small zones (they are attached at once), and read the allocator's byte count before and after: the Backend heap per attached zone
 * (the entry with its block, the version, the settings, the registry element, the attach table; the image bytes in COPY mode).  The numbers are printed; the checks are that every zone
 * is attached and that the figure is under a generous bound.  jemalloc only (FreeBSD). */
#ifdef __FreeBSD__
#include <malloc_np.h>
#include <sys/resource.h>
static uint64_t heap_allocated(void) {
    uint64_t epoch = 1;
    size_t l = sizeof(epoch);
    (void)mallctl("epoch", &epoch, &l, &epoch, l);
    size_t v = 0;
    l = sizeof(v);
    if (mallctl("stats.allocated", &v, &l, NULL, 0) != 0) return 0;
    return (uint64_t)v;
}
#else
static uint64_t heap_allocated(void) { return 0; }
#endif
static int run_heap(int nz, const char *mode) {
    printf("[heap per attached zone: %d zones, %s mode]\n", nz, mode);
    char dir[] = "/tmp/test_db_store_heap.XXXXXX";
    if (!mkdtemp(dir)) { perror("mkdtemp"); return 1; }
    char sdir[600];
    snprintf(sdir, sizeof(sdir), "%s/s", dir);
    static server_config_t cfg;
    char conf[2048];
    snprintf(conf, sizeof(conf),
             "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; store \"%s\"; store-mode %s; store-threads 2; }; };\n"
             "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n", sdir, mode);
    CHECK(parse_named_conf(conf, &cfg) == 0);
    atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
    rebuild_zone_db_from_config(&cfg, false);
    char msg[400];
    CHECK(db_store_frontend_open(&cfg.database, false, (uid_t)-1, (gid_t)-1, msg, sizeof(msg)) && db_store_dir_fd() >= 0);
    CHECK(db_store_start(&cfg) && db_store_enabled() && dbdir() != NULL);
    int a[2], f[2], cs[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, a) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, f) == 0 && socketpair(AF_UNIX, SOCK_SEQPACKET, 0, cs) == 0);
    int ends[3] = { a[1], f[1], cs[1] };
    for (int i = 0; i < 3; i++) fcntl(ends[i], F_SETFL, fcntl(ends[i], F_GETFL, 0) | O_NONBLOCK);
    park_register_worker(0, -1);
    CHECK(db_ingest_start(a[1], cs[1], f[1]));
    static ch_t mainc, fetchc;
    ch_init(&mainc, a[0], KDB_FROM_BACKEND);
    ch_init_fetch(&fetchc, f[0], KDB_FROM_BACKEND);
    kdb_enc_t e;
    kdb_enc_init(&e);
    kdb_msg_t m;
    kdb_enc_begin(&e, KDB_T_HELLO);
    kdb_enc_u16(&e, 1, KDB_VERSION); kdb_enc_str(&e, 2, "test-loader"); kdb_enc_str(&e, 3, "sqlite3"); kdb_enc_u32(&e, 4, 4242); kdb_enc_u32(&e, 5, KDB_FEAT_IMAGE); kdb_enc_u32(&e, 6, ZONE_IMAGE_VERSION);
    kdb_enc_end(&e);
    ch_send(a[0], &e);
    CHECK(ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_CONFIG);
    CHECK(ch_next(&mainc, &m, ANSWER_WAIT_MS) && m.type == KDB_T_DEBUG);
    usleep(200000);
    const uint64_t h0 = heap_allocated();
    const int per = 2500;
    for (int b = 0; b * per < nz; b++) {
        batch_begin(a[0], &e, (uint64_t)b + 1, b == 0 ? KDB_BATCH_STARTUP : KDB_BATCH_DIFF);
        int n = nz - b * per < per ? nz - b * per : per;
        for (int i = 0; i < n; i++) {
            char zn[32];
            snprintf(zn, sizeof(zn), "z%07d.test.", b * per + i);
            send_zone(a[0], &e, zn, 1, 0, 10000 + b * per + i);
        }
        batch_end(a[0], &e, &mainc, (uint64_t)b + 1, (uint32_t)n, 0);
    }
    for (int i = 0; i < 600 && dbdir()->attach_count() < (size_t)nz; i++) usleep(100000);
    usleep(500000);
    const size_t att = dbdir()->attach_count();
    const uint64_t h1 = heap_allocated();
    CHECK(att == (size_t)nz);
    printf("  attached %zu zones; sizeof(zone_db_entry_t) %zu, sizeof(zdir_elem_t) %zu, sizeof(zone_config_t) %zu, sizeof(zone_version_t) %zu, sizeof(zone_x_t) %zu\n", att, sizeof(zone_db_entry_t), sizeof(zdir_elem_t),
           sizeof(zone_config_t), sizeof(zone_version_t), sizeof(zone_x_t));
    if (h1 > h0 && att) printf("  heap: %llu -> %llu bytes allocated: %.1f bytes per attached zone\n", (unsigned long long)h0, (unsigned long long)h1, (double)(h1 - h0) / (double)att);
#ifdef __FreeBSD__
    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru) == 0) printf("  maxrss %ld KiB\n", ru.ru_maxrss);
#endif
    CHECK(h1 == 0 || att == 0 || (h1 - h0) / att < 4096);
    /* the zones taken out of memory and attached again from the store: in MAP mode the image is the mapped file (no heap), in COPY mode a buffer */
    for (int i = 0; i < nz; i++) {
        char zn[32];
        snprintf(zn, sizeof(zn), "z%07d.test.", i);
        CHECK(dbreg_test_evict("default", zn));
    }
    for (int i = 0; i < 6000 && (dbdir()->attach_count() > 0 || dbreg_evict_inflight() != 0); i++) { zone_retire_process(true); usleep(10000); }
    const uint64_t h2 = heap_allocated();
    CHECK(dbdir()->attach_count() == 0);
    for (int i = 0; i < nz; i++) {
        char zn[32];
        snprintf(zn, sizeof(zn), "z%07d.test.", i);
        db_store_attach_zone("default", zn);
    }
    for (int i = 0; i < 600 && dbdir()->attach_count() < (size_t)nz; i++) usleep(100000);
    usleep(500000);
    const uint64_t h3 = heap_allocated();
    CHECK(dbdir()->attach_count() == (size_t)nz);
    if (h3 > h2 && nz > 0) printf("  attached again from the store: %.1f bytes per attached zone (heap %llu -> %llu)\n", (double)(h3 - h2) / (double)nz, (unsigned long long)h2, (unsigned long long)h3);
    if (nz > 0) printf("  what memory-limit counts for an attached zone (resident bytes of the zone totals / zones): %llu\n", (unsigned long long)(resident_bytes() / (uint64_t)nz));
    printf("%d checks, %d failed\n", g_checks, g_failed);
    char rm[700];
    snprintf(rm, sizeof(rm), "rm -rf %s", dir);
    (void)!system(rm);
    fflush(stdout);
    test_exit(g_failed ? 1 : 0);
}

/* ---------------------------------------------------------------- a primary of the database that is not in memory becomes a secondary, and a zone that karidns.conf hides and shows again */
/* `test_db_store kind [map|copy] [CASE]`: the store protocol (changes, a pass, fetches) and domains.type MASTER / NATIVE -> SLAVE.  Before, the reconcile made the record a memory of a secondary at once
 * (its image released): a zone out of memory was REFUSED, or got the NXDOMAIN of a zone above it, and then was not answered before its first transfer.  Phase 0: the cases (CASE: one of them alone).
 * Phase 1: zones are left in the middle of the change and the process ends with no clean stop.  Phase 2: a new process on the same store, first with no loader, then with one. */
#define KC_DROP (-100)                                                  /* kc_ask(): not answered (a worker parks or drops the query) */
#define KC_NODATA 0
typedef struct { char name[64]; uint64_t id; int64_t sid; bool done; } kc_req_t;
static kc_req_t g_kr[4096];
static int g_nkr;
static pz_t g_kz[64];                                                   /* the zones of the test's database, for a pass */
static int g_nkz;
static int g_ka[2], g_kf[2], g_kcs[2];
static ch_t g_kmain, g_kfetch;
static kdb_enc_t g_ke;
static uint64_t g_kbid = 1, g_kcur = 100;
static int64_t g_ksid = 3000;
static server_config_t g_kcfg;
static const char *g_konly;
static bool g_kunst;                                                    /* kc_change(): the source has no version stamps (no change log): an entry says only the kind */
static bool g_kforce;                                                   /* kc_change(): the entry is one of `karictl reload <zone>` (KDB_EF_FORCE) */
static uint64_t g_kreq;                                                 /* ... and the batch is the answer to this reload request: BATCH_RESULT comes when the body is here (it is not waited for) */

/* what the Backend answers for www.<zone> A: the last octet of the address (80 + serial % 4), KC_NODATA, -rcode, or KC_DROP */
static int kc_ask_with(worker_ctx_t *wc, compress_ctx_t *cc, const char *zone) {
    char q[96];
    uint8_t o[1232];
    snprintf(q, sizeof(q), "www.%s", zone);
    const int rl = ask_engine(wc, cc, q, 1, o);
    if (rl <= 12) return KC_DROP;
    if ((o[3] & 0x0F) != 0) return -(o[3] & 0x0F);
    if (((o[6] << 8) | o[7]) == 0) return KC_NODATA;
    for (int i = 12; i + 4 <= rl; i++)
        if (o[i] == 192 && o[i + 1] == 0 && o[i + 2] == 2 && o[i + 3] >= 80 && o[i + 3] <= 83) return o[i + 3];
    return KC_NODATA;
}
static int kc_ask(const char *zone) { return kc_ask_with(&g_wctx, &g_cc, zone); }
static const char *kc_str(int a) {
    static char b[4][48];
    static int n;
    char *s = b[n++ & 3];
    if (a == KC_DROP) snprintf(s, sizeof(b[0]), "no answer");
    else if (a == -5) snprintf(s, sizeof(b[0]), "REFUSED");
    else if (a == -3) snprintf(s, sizeof(b[0]), "NXDOMAIN");
    else if (a < 0) snprintf(s, sizeof(b[0]), "rcode %d", -a);
    else if (a == KC_NODATA) snprintf(s, sizeof(b[0]), "NOERROR, no address");
    else snprintf(s, sizeof(b[0]), "192.0.2.%d", a);
    return s;
}
/* the same for a zone that may be out of memory: a query that is not answered asks for the zone and looks again, as a worker does */
static int kc_ask_cold(const char *zone) {
    int r = kc_ask(zone);
    for (const int64_t end = mono_ms() + 10000; r == KC_DROP && mono_ms() < end;)      /* (over memory-limit the zone may be taken out again before it is asked for: a worker asks once more) */
        if (attach_mem(zone, 5000)) r = kc_ask(zone);
    return r;
}

static bool kc_rec(const char *zone, store_zone_t *z) {
    char n[64];
    snprintf(n, sizeof(n), "%s", zone);
    const size_t l = strlen(n);
    if (l > 0 && n[l - 1] == '.') n[l - 1] = '\0';
    memset(z, 0, sizeof(*z));
    return zrec(db_store_handle(), n, z);
}
static const char *kc_recstr(const char *zone) {
    static char b[4][160];
    static int n;
    char *s = b[n++ & 3];
    store_zone_t z;
    if (!kc_rec(zone, &z)) snprintf(s, sizeof(b[0]), "no record");
    else
        snprintf(s, sizeof(b[0]), "record %s, serial %u, stamp %llu, flags %#x%s%s%s%s", z.state == STORE_STATE_STORED ? "STORED" : "KNOWN", (unsigned)z.serial, (unsigned long long)z.stamp_gen,
                 (unsigned)z.flags, (z.flags & STORE_F_NONSTORE) ? (z.flags & STORE_F_KIND_CHG) ? " NONSTORE CHANGES" : " NONSTORE" : (z.flags & STORE_F_KIND_CHG) ? " CHANGES" : "", (z.flags & STORE_F_STALE) ? " STALE" : "", (z.flags & STORE_F_REJECTED_NEW) ? " REJECTED" : "",
                 (z.flags & STORE_F_SIGNER_HELD) ? " HELD" : "");
    return s;
}
/* 1: the registry's entry of the zone is a secondary, 0: a primary, -1: there is none */
static int kc_secondary(const char *zone) {
    zone_db_entry_t *e = dbreg_pin_entry("default", zone);
    if (!e) return -1;
    const int r = e->is_secondary ? 1 : 0;
    xfr_entry_release(e);
    return r;
}

/* the FETCH_REQs that come until the stream has been quiet for `ms` */
static void kc_poll(int ms) {
    kdb_msg_t m;
    while (ch_next(&g_kfetch, &m, ms)) {
        if (m.type != KDB_T_FETCH_REQ || g_nkr == (int)(sizeof(g_kr) / sizeof(g_kr[0]))) continue;
        kc_req_t *r = &g_kr[g_nkr++];
        snprintf(r->name, sizeof(r->name), "%s", m.u.fetch_req.name);
        r->id = m.u.fetch_req.request_id;
        r->sid = m.u.fetch_req.source_id;
        r->done = false;
    }
}
static kc_req_t *kc_open(const char *zone) {
    for (int i = g_nkr - 1; i >= 0; i--)
        if (!g_kr[i].done && strcmp(g_kr[i].name, zone) == 0) return &g_kr[i];
    return NULL;
}
static int kc_count(const char *zone) {
    int n = 0;
    for (int i = 0; i < g_nkr; i++) n += strcmp(g_kr[i].name, zone) == 0;
    return n;
}
static kc_req_t *kc_want(const char *zone, int ms) {
    const int64_t end = mono_ms() + ms;
    kc_req_t *r;
    while (!(r = kc_open(zone)) && mono_ms() < end) kc_poll(20);
    return r;
}

/* the database says this of the zone now (one entry of a CHANGES message), and the Backend has recorded it */
static int g_kserr;                                                     /* ... and what it said of the store (BATCH_RESULT tag 7) */
static void kc_change(const char *zone, int64_t sid, int op, int kind, uint64_t gen, bool hold) {
    pc_t c;
    kdb_msg_t m;
    memset(&c, 0, sizeof(c));
    c.sid = sid;
    c.op = (uint8_t)op;
    c.has_name = true;
    snprintf(c.name, sizeof(c.name), "%s", zone);
    if (op == KDB_CH_UPSERT) {
        c.kind = (uint8_t)kind;
        c.stamped = !g_kunst;
        c.gen = g_kunst ? 0 : gen;
        c.time = 10 * c.gen;
        c.hold = hold;
        c.force = g_kforce;
    }
    int i = 0;
    while (i < g_nkz && strcmp(g_kz[i].name, zone) != 0) i++;
    if (op == KDB_CH_UPSERT && i < (int)(sizeof(g_kz) / sizeof(g_kz[0]))) {
        if (i == g_nkz) g_nkz++;
        memset(&g_kz[i], 0, sizeof(g_kz[i]));
        g_kz[i].sid = sid;
        snprintf(g_kz[i].name, sizeof(g_kz[i].name), "%s", zone);
        g_kz[i].kind = (uint8_t)kind;
        g_kz[i].stamped = c.stamped;
        g_kz[i].gen = c.gen;
        g_kz[i].time = c.time;
    } else if (op == KDB_CH_DELETE && i < g_nkz) {
        g_kz[i] = g_kz[--g_nkz];
    }
    p_batch_begin(g_ka[0], &g_ke, g_kbid, g_kreq ? KDB_BATCH_ZONE : KDB_BATCH_AUTO, g_kreq);
    p_changes(g_ka[0], &g_ke, g_kbid, g_kreq ? 0 : ++g_kcur, !g_kreq, &c, 1);
    p_batch_end(g_ka[0], &g_ke, g_kbid++, op == KDB_CH_UPSERT ? 1 : 0, op == KDB_CH_DELETE ? 1 : 0);
    if (!g_kreq) {
        const bool ok = p_result(&g_kmain, &m, STORE_IO_WAIT_MS);
        CHECK(ok);
        g_kserr = ok ? (int)m.u.batch_result.store_error : -1;
    }
}
#define kc_sec(zone, sid, gen) kc_change(zone, sid, KDB_CH_UPSERT, KDB_ZK_SECONDARY, gen, false)
#define kc_pri(zone, sid, gen) kc_change(zone, sid, KDB_CH_UPSERT, KDB_ZK_PRIMARY, gen, false)

/* a complete pass: every zone of the database is listed (one that is not would be deleted by the sweep at its end) */
static void kc_pass(void) {
    kdb_msg_t m;
    p_batch_begin(g_ka[0], &g_ke, g_kbid, KDB_BATCH_FULL, 0);
    p_manifest_begin(g_ka[0], &g_ke, g_kbid, (uint64_t)g_nkz, ++g_kcur, true);
    p_manifest_page(g_ka[0], &g_ke, g_kbid, 0, g_kz, g_nkz);
    p_manifest_end(g_ka[0], &g_ke, g_kbid, (uint64_t)g_nkz, 0, g_kcur, true);
    p_batch_end(g_ka[0], &g_ke, g_kbid++, (uint32_t)g_nkz, 0);
    const bool ok = p_result(&g_kmain, &m, STORE_IO_WAIT_MS);
    CHECK_MSG(ok && m.u.batch_result.n_deleted == 0 && m.u.batch_result.n_rejected == 0, "the pass: answered %d, deleted %u, rejected %u", ok, ok ? (unsigned)m.u.batch_result.n_deleted : 0u,
              ok ? (unsigned)m.u.batch_result.n_rejected : 0u);
}

/* the answer to a request: the zone is a secondary now (no data; settings NULL: none, which the Backend refuses: a secondary needs masters) */
static void kc_send_kind(kc_req_t *r, int64_t sid, const char *settings, uint8_t kind) {
    uint8_t dg[KDB_DIGEST_LEN];
    memset(dg, 0xCD, sizeof(dg));
    if (!r) return;
    r->done = true;
    kdb_enc_begin(&g_ke, KDB_T_ZONE_BEGIN);
    kdb_enc_u16(&g_ke, 1, 0); kdb_enc_name(&g_ke, 2, r->name); kdb_enc_i64(&g_ke, 3, sid); kdb_enc_u8(&g_ke, 4, kind);
    kdb_enc_u32(&g_ke, 5, 0); kdb_enc_u32(&g_ke, 6, 0); kdb_enc_u64(&g_ke, 7, 0); kdb_enc_bytes(&g_ke, 8, dg, sizeof(dg));
    if (settings) kdb_enc_str(&g_ke, 9, settings);
    kdb_enc_u64(&g_ke, 11, r->id);
    kdb_enc_end(&g_ke);
    kdb_enc_begin(&g_ke, KDB_T_ZONE_END);
    kdb_enc_u64(&g_ke, 1, 0);
    kdb_enc_end(&g_ke);
    ch_send(g_kf[0], &g_ke);
}
static void kc_send_sec(kc_req_t *r, int64_t sid, const char *settings) { kc_send_kind(r, sid, settings, KDB_ZK_SECONDARY); }
#define KC_MASTERS "masters { 192.0.2.1; };"
static void kc_send_pri(kc_req_t *r, int64_t sid, uint32_t serial) {
    if (!r) return;
    r->done = true;
    send_zone(g_kf[0], &g_ke, r->name, serial, r->id, sid);
}

/* the change is over: every request for the zone is answered (it may be asked for again) until the registry's entry is a secondary and the record is the memory of one */
static bool kc_finish(const char *zone, int64_t sid, int ms) {
    const int64_t end = mono_ms() + ms;
    store_zone_t z;
    for (;;) {
        snapshot_apply_db_delta();
        dbreg_sold_reap();
        if (kc_secondary(zone) == 1 && kc_rec(zone, &z) && (z.flags & STORE_F_NONSTORE)) return true;
        if (mono_ms() >= end) break;
        kc_poll(20);
        kc_req_t *r = kc_open(zone);
        if (r) kc_send_sec(r, sid, KC_MASTERS);
    }
    printf("    %s did not become a secondary in %d ms: entry %d (1: a secondary, 0: a primary, -1: none), %s, asked for %d time(s)\n", zone, ms, kc_secondary(zone), kc_recstr(zone), kc_count(zone));
    return false;
}
/* the answer once the delta that shows the new entry is published (bounded; a zone that answers is read once) */
static int kc_ask_after(const char *zone, int ms) {
    const int64_t end = mono_ms() + ms;
    int r;
    while ((r = kc_ask(zone)) == KC_DROP && mono_ms() < end) {
        snapshot_apply_db_delta();
        usleep(2000);
    }
    return r;
}

/* a zone of the database, a primary, stored with the stamp 1 and not in memory */
static int64_t kc_new(const char *zone, uint32_t serial) {
    const int64_t sid = ++g_ksid;
    char n[64];
    kc_pri(zone, sid, 1);
    kc_req_t *r = kc_want(zone, 10000);
    CHECK_MSG(r != NULL, "%s: the body was not asked for", zone);
    kc_send_pri(r, sid, serial);
    snprintf(n, sizeof(n), "%s", zone);
    n[strlen(n) - 1] = '\0';
    CHECK_MSG(wait_rec(db_store_handle(), n, STORE_STATE_STORED, serial, 1, false, 10000), "%s: %s", zone, kc_recstr(zone));
    if (in_memory(zone)) CHECK(evict_zone(zone));
    CHECK_MSG(stored_only(zone), "%s is in memory before the case", zone);
    return sid;
}

/* queries for two zones that go on all the time: one that gets REFUSED, another rcode or a wrong address is a gap whatever is in memory (not answered: a zone out of memory, a worker would park) */
typedef struct { const char *zone[2]; _Atomic bool stop; _Atomic uint64_t ok, bad, dropped; _Atomic int first_bad; pthread_t th; bool on; } kc_rd_t;
static void *kc_reader(void *arg) {
    kc_rd_t *r = arg;
    static _Thread_local worker_ctx_t wc;
    static _Thread_local compress_ctx_t cc;
    memset(&wc, 0, sizeof(wc));
    while (!atomic_load(&r->stop))
        for (int i = 0; i < 2; i++) {
            const int a = kc_ask_with(&wc, &cc, r->zone[i]);
            if (a >= 80) atomic_fetch_add(&r->ok, 1);
            else if (a == KC_DROP) atomic_fetch_add(&r->dropped, 1);
            else if (atomic_fetch_add(&r->bad, 1) == 0) atomic_store(&r->first_bad, a);
        }
    return NULL;
}
static void kc_rd_start(kc_rd_t *r, const char *a, const char *b) {
    memset(r, 0, sizeof(*r));
    r->zone[0] = a;
    r->zone[1] = b;
    r->on = pthread_create(&r->th, NULL, kc_reader, r) == 0;
    CHECK(r->on);
}
static void kc_rd_stop(kc_rd_t *r) {
    atomic_store(&r->stop, true);
    if (r->on) pthread_join(r->th, NULL);
}

/* the hook between the copy of the primary's data and the commit of the secondary (the ingest thread) */
enum { KCH_NONE = 0, KCH_MOVE, KCH_BUSY, KCH_NOMEM };
static _Atomic int g_kch_mode, g_kch_left, g_kch_calls, g_kch_ms;      /* (g_kch_ms: the time a copy takes, KCH_BUSY) */
static const char *g_kch_zone;
static int64_t g_kch_sid;
static int kc_move(const char *zone, int64_t sid, int kind, uint64_t gen) {      /* another entry of the database is recorded in the window (the reconcile thread) */
    db_recon_entry_t re;
    uint32_t zid = STORE_NONE;
    memset(&re, 0, sizeof(re));
    re.source_id = sid;
    re.name = zone;
    re.kind = (uint8_t)kind;
    re.stamped = true;
    re.gen = gen;
    re.time = 10 * gen;
    return db_recon_change("default", &re, &zid);
}
static void kc_hook(zone_db_entry_t *old) {
    const int mode = atomic_load(&g_kch_mode);
    if (mode == KCH_NONE || atomic_fetch_sub(&g_kch_left, 1) <= 0) return;
    atomic_fetch_add(&g_kch_calls, 1);
    if (mode == KCH_MOVE) {
        (void)kc_move(g_kch_zone, g_kch_sid, KDB_ZK_PRIMARY, 3);
        return;
    }
    if (mode == KCH_NOMEM) {                                             /* (the commit that follows has no memory) */
        atomic_store(&dbreg_test_commit_nomem, 1);
        return;
    }
    if (atomic_load(&g_kch_ms) > 0) usleep((useconds_t)atomic_load(&g_kch_ms) * 1000);
    zone_image_t *img = zone_img(old->domain, 1);                        /* (an UPDATE that published a version after the copy, the same data: the commit is refused and made again) */
    zone_version_t *nv = img ? zone_version_new_ext(img, dns_alloc_size(img, img->total_size), NULL, NULL) : NULL;
    if (!nv) {
        free(img);
        return;
    }
    pthread_mutex_lock(&old->writer_lock);
    zone_install_version(old, nv, atomic_load(&old->rcu.active), false);
    pthread_mutex_unlock(&old->writer_lock);
}
/* the hook after the commit of the secondary and the write of its copy, before the record is changed (the ingest thread); NULL address: a build that has no such step */
extern void (*_Atomic db_ingest_test_handover_done_hook)(zone_db_entry_t *ne) __attribute__((weak));
enum { KCD_NONE = 0, KCD_MOVE, KCD_EXIT, KCD_SETTINGS, KCD_REFUSED };
static _Atomic int g_kcd_mode, g_kcd_calls, g_kcd_claimed, g_kcd_stored;
static void kc_done_hook(zone_db_entry_t *ne) {
    const int mode = atomic_exchange(&g_kcd_mode, KCD_NONE);
    if (mode == KCD_NONE) return;
    store_zone_t z;
    atomic_fetch_add(&g_kcd_calls, 1);
    atomic_store(&g_kcd_claimed, atomic_load(&ne->is_transferring) ? 1 : 0);
    atomic_store(&g_kcd_stored, kc_rec(g_kch_zone, &z) && z.state == STORE_STATE_STORED ? 1 : 0);
    if (mode == KCD_SETTINGS) {                                          /* (the database has newer settings of the secondary) */
        (void)kc_move(g_kch_zone, g_kch_sid, KDB_ZK_SECONDARY, 3);
        return;
    }
    if (mode == KCD_REFUSED) {                                           /* (the loader refuses the settings that were asked for since: what the end of such a request does) */
        if (db_store_commit_begin("default", g_kch_zone, NULL) == DBC_OK) db_store_mark_refused("default", g_kch_zone, STORE_F_REJECTED_NEW | STORE_F_REJ_LIMIT, 0);
        db_store_commit_end();
        return;
    }
    if (mode == KCD_MOVE) {
        (void)kc_move(g_kch_zone, g_kch_sid, KDB_ZK_PRIMARY, 3);
        return;
    }
    printf("  the process ends after the handover of %s, before its record changes: %s, the transfers held %d\n", g_kch_zone, kc_recstr(g_kch_zone), atomic_load(&g_kcd_claimed));
    CHECK_MSG(atomic_load(&g_kcd_claimed) == 1 && atomic_load(&g_kcd_stored) == 1, "between the handover and the record: transfers held %d, the old image there %d", atomic_load(&g_kcd_claimed),
              atomic_load(&g_kcd_stored));
    gc_end();
    printf("%d checks, %d failed\n", g_checks, g_failed);
    test_exit(g_failed ? 1 : 0);
}

static const char *g_kfrom, *g_kuntil;                                   /* a phase with a part of the cases of a function: from this one (what is before it is passed over), until this one */
static bool kc_case(const char *name, const char *what) {
    static bool until;
    if (g_konly && strcmp(g_konly, name) != 0) return false;
    if (g_kfrom && strcmp(g_kfrom, name) == 0) g_kfrom = NULL;
    if (g_kuntil && strcmp(g_kuntil, name) == 0) until = true;
    if (g_kfrom || until) return false;
    printf("  -- %s: %s\n", name, what);
    return true;
}

static bool g_ktwo;                                                      /* a second view, "other", with a database of its own (kv_cases()) */
static bool g_kbulk;                                                     /* ... the first fill is unlogged, as it is in a server */
static void kc_start(const char *dir, const char *mode) {
    char sdir[600], conf[2048], msg[400];
    snprintf(sdir, sizeof(sdir), "%s/s", dir);
    snprintf(conf, sizeof(conf),
             "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; store \"%s\"; store-mode %s; "
             "store-threads 2; store-hot-list no; %s}; };\n"
             "view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n%s", sdir, mode, g_ktwo ? "loader-threads 2; fetch-concurrency 16; " : "",
             g_ktwo ? "view \"other\" { match-clients { any; }; database-file \"/nonexistent/o.db\"; };\n" : "");
    atomic_store(&db_store_test_no_early_bulk, !g_kbulk);               /* (a store that writes its journal from the start: the process ends with no clean stop) */
    CHECK(parse_named_conf(conf, &g_kcfg) == 0);
    atomic_store_explicit(&g_config_db.active, &g_kcfg, memory_order_release);
    rebuild_zone_db_from_config(&g_kcfg, false);
    CHECK(db_store_frontend_open(&g_kcfg.database, false, (uid_t)-1, (gid_t)-1, msg, sizeof(msg)) && db_store_dir_fd() >= 0);
    CHECK(db_store_start(&g_kcfg) && db_store_enabled());
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, g_ka) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, g_kf) == 0 && socketpair(AF_UNIX, SOCK_SEQPACKET, 0, g_kcs) == 0);
    const int ends[3] = { g_ka[1], g_kf[1], g_kcs[1] };
    for (int i = 0; i < 3; i++) fcntl(ends[i], F_SETFL, fcntl(ends[i], F_GETFL, 0) | O_NONBLOCK);
    park_register_worker(0, -1);
    memset(&g_wctx, 0, sizeof(g_wctx));
    g_query_bg_fetch = no_bg_fetch;
    g_query_bg_attach = no_bg_fetch;
    CHECK(db_ingest_start(g_ka[1], g_kcs[1], g_kf[1]));
    ch_init(&g_kmain, g_ka[0], KDB_FROM_BACKEND);
    ch_init_fetch(&g_kfetch, g_kf[0], KDB_FROM_BACKEND);
    kdb_enc_init(&g_ke);
}
static bool g_kold;                                                      /* the loader does not speak the store protocol: it sends its zones in batches, as before 0.7 */
static void kc_hello(void) {
    kdb_msg_t m;
    kdb_enc_begin(&g_ke, KDB_T_HELLO);
    kdb_enc_u16(&g_ke, 1, KDB_VERSION); kdb_enc_str(&g_ke, 2, "test-loader"); kdb_enc_str(&g_ke, 3, "sqlite3"); kdb_enc_u32(&g_ke, 4, 4242); kdb_enc_u32(&g_ke, 5, (g_kold ? 0 : KDB_FEAT_STORE) | KDB_FEAT_IMAGE | KDB_FEAT_NOT_READ | KDB_FEAT_BATCH_STATUS);
    kdb_enc_u32(&g_ke, 6, ZONE_IMAGE_VERSION);
    kdb_enc_end(&g_ke);
    ch_send(g_ka[0], &g_ke);
    CHECK(ch_next(&g_kmain, &m, ANSWER_WAIT_MS) && m.type == KDB_T_CONFIG && m.u.config.store_proto == !g_kold && m.u.config.not_read);
    CHECK(ch_next(&g_kmain, &m, ANSWER_WAIT_MS) && m.type == KDB_T_DEBUG);
}

/* the serial of the secondary's stored copy (the reserved view); 0: there is none */
static uint32_t kc_copy_serial(const char *zone) {
    store_t *st = db_store_handle();
    char k[XFR_KEY_MAX + 1];
    const int vid = xfr_store_vid(), kl = xfr_key_make("default", XFR_K_DB_SLAVE, zone, k, sizeof(k));
    if (!st || vid < 0 || kl <= 0) return 0;
    store_zone_t z;
    store_read_lock();
    const uint32_t zid = store_find(st, (uint16_t)vid, k, (size_t)kl);
    const bool ok = zid != STORE_NONE && store_zone_get(st, zid, &z) == 0 && z.state == STORE_STATE_STORED;
    store_read_unlock();
    return ok ? z.serial : 0;
}
/* the process is about to end with no clean stop: what it has written is on disk */
static void kc_settle(void) {
    store_stats_t ss;
    for (int i = 0; i < 2000; i++) {
        store_stats(db_store_handle(), &ss);
        if (ss.committed_lsn >= ss.lsn) return;
        usleep(5000);
    }
    CHECK_MSG(false, "the journal is not on disk after 10 s: lsn %" PRIu64 ", on disk %" PRIu64, ss.lsn, ss.committed_lsn);
}
/* does the state of the zone's copy say that the last refresh failed?  -1: no copy, or no state */
static int kc_copy_failed(const char *zone) {
    store_t *st = db_store_handle();
    char k[XFR_KEY_MAX + 1];
    const int vid = xfr_store_vid(), kl = xfr_key_make("default", XFR_K_DB_SLAVE, zone, k, sizeof(k));
    if (!st || vid < 0 || kl <= 0) return -1;
    store_zone_t z;
    xfr_state_t s;
    store_read_lock();
    const uint32_t zid = store_find(st, (uint16_t)vid, k, (size_t)kl);
    const bool ok = zid != STORE_NONE && store_zone_get(st, zid, &z) == 0 && z.state == STORE_STATE_STORED;
    store_read_unlock();
    return ok && xfr_state_decode(z.digest, sizeof(z.digest), &s) == 0 ? (s.flags & XFR_SF_FAILED) != 0 : -1;
}
/* the first transfer of the zone ends with this serial (what the transfer thread does: the install, then the store's copy, as the holder of is_transferring) */
static void kc_transfer_x(const char *zone, uint32_t serial, bool stored) {       /* stored: its copy is in the store afterwards; false: it is not looked at */
    zone_db_entry_t *e = dbreg_pin_entry("default", zone);
    const xfr_store_ops_t *xo = atomic_load(&g_xfr_ops);
    CHECK_MSG(e && e->is_secondary && xo && xo->after_refresh, "%s: no secondary to transfer", zone);
    if (e && e->is_secondary && xo && xo->after_refresh) {
        bool idle = false;
        for (int i = 0; i < 5000 && !atomic_compare_exchange_strong(&e->is_transferring, &idle, true); i++) {
            idle = false;
            usleep(1000);
        }
        zone_image_t *img = zone_img(zone, serial);
        zone_version_t *nv = img ? zone_version_new_ext(img, dns_alloc_size(img, img->total_size), NULL, NULL) : NULL;
        CHECK(nv != NULL);
        if (nv) {
            zone_x_t *x = zone_x_need(e);
            pthread_mutex_lock(&e->writer_lock);
            atomic_store(&e->serial, serial);
            atomic_store(&e->refresh, 3600);
            atomic_store(&e->retry, 600);
            atomic_store(&e->expire, 86400);
            atomic_store(&e->last_successful_transfer, time(NULL));
            if (x) {
                atomic_store(&x->xfr_take_any_serial, false);
                atomic_store(&x->xfr_axfr_once, false);
            }
            zone_install_version(e, nv, atomic_load(&e->rcu.active), false);
            pthread_mutex_unlock(&e->writer_lock);
            xo->after_refresh(e, XFR_OUT_TRANSFERRED, time(NULL));
        }
        atomic_store(&e->is_transferring, false);
    }
    if (e) xfr_entry_release(e);
    if (!stored) return;
    for (int i = 0; i < 1000 && kc_copy_serial(zone) != serial; i++) usleep(5000);
    CHECK_MSG(kc_copy_serial(zone) == serial, "%s: the copy of the transfer has the serial %u, want %u", zone, (unsigned)kc_copy_serial(zone), (unsigned)serial);
}
static void kc_transfer(const char *zone, uint32_t serial) { kc_transfer_x(zone, serial, true); }

/* the loader's answer makes the zone a secondary, and that work is over (the entry is there and no transfer is held back): whatever its record says */
static bool kc_become(const char *zone, int64_t sid) {
    kc_sec(zone, sid, 2);
    kc_send_sec(kc_want(zone, 10000), sid, KC_MASTERS);
    for (int i = 0; i < 2000; i++) {
        zone_db_entry_t *e = dbreg_pin_entry("default", zone);
        const bool ok = e && e->is_secondary && !atomic_load(&e->is_transferring);
        if (e) xfr_entry_release(e);
        if (ok) {
            snapshot_apply_db_delta();
            return true;
        }
        usleep(5000);
    }
    return false;
}
/* a change of another zone comes: its body is asked for at once, whatever waits (before the fix: after the pause of five seconds of the zone that waits) */
static void kc_other(const char *zone, const char *what) {
    const int64_t sid = ++g_ksid, t0 = mono_ms();
    kc_pri(zone, sid, 1);
    kc_req_t *r = kc_want(zone, 2500);
    CHECK_MSG(r != NULL, "%s: the body of another zone that changed was not asked for in %lld ms", what, (long long)(mono_ms() - t0));
    if (!r) r = kc_want(zone, 10000);
    kc_send_pri(r, sid, 1);
}

/* `karictl reload <zone>` of a zone that the database has as a secondary now (stamp gen), up to the request for its settings: the fetch is the reload's own (req_fetch_start()), and its answer waits */
static kc_req_t *kc_reload_kind(const char *zone, int64_t sid, uint64_t gen, int kind) {
    kdb_msg_t m;
    const uint64_t id = db_ingest_reload(false, "default", zone, false);
    bool got = false;
    while (id && !got && ch_next(&g_kmain, &m, ANSWER_WAIT_MS)) got = m.type == KDB_T_RELOAD_REQ && m.u.reload_req.request_id == id;
    CHECK_MSG(got, "the loader was not asked to reload %s (request %llu)", zone, (unsigned long long)id);
    if (!got) return NULL;
    g_kreq = id;
    g_kforce = true;                                                     /* (as the loader marks it; the operator did not say `force`) */
    kc_change(zone, sid, KDB_CH_UPSERT, kind, gen, false);
    g_kforce = false;
    g_kreq = 0;
    return kc_want(zone, 10000);
}
static kc_req_t *kc_reload(const char *zone, int64_t sid, uint64_t gen) { return kc_reload_kind(zone, sid, gen, KDB_ZK_SECONDARY); }
/* what karictl is told */
static bool kc_reload_result(db_reload_result_t *rr) {
    kdb_msg_t m;
    bool have = false;
    memset(rr, 0, sizeof(*rr));
    const bool end = p_result(&g_kmain, &m, STORE_IO_WAIT_MS);
    for (int i = 0; i < 500 && !have; i++)
        if (!(have = db_ingest_reload_result(rr))) usleep(10000);
    return end && have;
}

/* the scan of the wanted bodies is over: nothing but a new reason makes it look at the store again.  false: it still runs after ms */
static bool kc_scan_over(int ms) {
    const int64_t end = mono_ms() + ms;
    bool on = true;
    while ((db_ingest_fill_scan(&on), on) && mono_ms() < end) kc_poll(20);
    return !on;
}
/* the answer to a request: the loader is busy (overload, no verdict on the zone) */
static void kc_send_busy(kc_req_t *r, int64_t sid) {
    if (!r) return;
    r->done = true;
    kdb_enc_begin(&g_ke, KDB_T_ZONE_FAILED);
    kdb_enc_u16(&g_ke, 1, g_pview); kdb_enc_name(&g_ke, 2, r->name); kdb_enc_i64(&g_ke, 3, sid); kdb_enc_str(&g_ke, 4, KDB_FETCH_BUSY_REASON); kdb_enc_u64(&g_ke, 5, r->id);
    kdb_enc_end(&g_ke);
    ch_send(g_kf[0], &g_ke);
}
/* ... the database could not be read (no verdict on the zone), or it could, and the zone is refused */
/* ... the zone is over a limit that the loader has */
static void kc_send_limit(kc_req_t *r) {
    if (!r) return;
    r->done = true;
    kdb_enc_begin(&g_ke, KDB_T_ZONE_FAILED);
    kdb_enc_u16(&g_ke, 1, g_pview); kdb_enc_name(&g_ke, 2, r->name); kdb_enc_i64(&g_ke, 3, 0); kdb_enc_str(&g_ke, 4, "test: more records than max-zone-records"); kdb_enc_u64(&g_ke, 5, r->id);
    kdb_enc_end(&g_ke);
    ch_send(g_kf[0], &g_ke);
}
static void kc_send_failed(kc_req_t *r, bool not_read) {
    if (!r) return;
    r->done = true;
    kdb_enc_begin(&g_ke, KDB_T_ZONE_FAILED);
    kdb_enc_u16(&g_ke, 1, g_pview); kdb_enc_name(&g_ke, 2, r->name); kdb_enc_i64(&g_ke, 3, 0); kdb_enc_str(&g_ke, 4, not_read ? "test: the database is away" : "test: the zone has no SOA"); kdb_enc_u64(&g_ke, 5, r->id);
    if (not_read) kdb_enc_u8(&g_ke, 6, 1);
    kdb_enc_end(&g_ke);
    ch_send(g_kf[0], &g_ke);
}
/* ... a primary whose settings name masters, which the Backend refuses */
static void kc_send_pri_bad(kc_req_t *r, int64_t sid, uint32_t serial) {
    if (!r) return;
    r->done = true;
    zone_image_t *img = zone_img(r->name, serial);
    zi_zone_msgs(&g_ke, 0, r->name, sid, serial, img, r->id, KC_MASTERS, NULL, 0, (int)serial);
    zone_image_free(img);
    ch_send(g_kf[0], &g_ke);
}
/* one question; a zone that the store has is brought in, one that has no body yet is not (that would ask the loader for it a second time, a request that this loader does not answer: the zone would be LOADING) */
static int kc_ask_stored(const char *zone) {
    store_zone_t z;
    const int a = kc_ask(zone);
    return a == KC_DROP && kc_rec(zone, &z) && z.state == STORE_STATE_STORED && !(z.flags & STORE_F_NONSTORE) ? kc_ask_cold(zone) : a;
}
/* the zone answers with want (80 + serial % 4) within ms; *last: the last answer */
static bool kc_until(const char *zone, int want, int ms, int *last) {
    const int64_t end = mono_ms() + ms;
    while ((*last = kc_ask_stored(zone)) != want && mono_ms() < end) {
        snapshot_apply_db_delta();
        usleep(10000);
    }
    return *last == want;
}

/* ---- the store does not take the version of a primary ----
 * the writes of images fail with this error (0: they work), except those of a thread that says so; a write that failed is counted */
static _Atomic int g_kw_err, g_kw_tries;
static const char *_Atomic g_kw_zone;                                    /* the failed writes of this zone are counted apart (kw_send_failing()) */
static _Atomic int g_kw_zone_tries;
static _Thread_local bool t_kw_zone;                                     /* this thread is in the commit of that zone (kt_commit_hook()) */
static _Thread_local bool t_kw_works;
static _Thread_local const char *t_kw_move;                              /* the database changes this zone back to a primary while the next image of this thread is written */
static int64_t g_kw_move_sid;
static int g_kw_move_known;                                              /* ... and from then on so many records without an image cannot be written (of any thread: g_kw_known) */
static _Atomic int g_kw_known;
static _Atomic int g_kw_flags;                                           /* so many writes of a record's flags fail (of any thread) */
static _Thread_local bool t_kw_del;                                      /* the deletes of this thread fail */
static int kw_fault(const char *op, uint32_t zid) {
    (void)zid;
    if (t_kw_del && strcmp(op, "delete") == 0) return -EIO;
    if (t_kw_move && strcmp(op, "put") == 0) {
        const char *zn = t_kw_move;
        t_kw_move = NULL;
        (void)kc_move(zn, g_kw_move_sid, KDB_ZK_PRIMARY, 5);
        atomic_store(&g_kw_known, g_kw_move_known);
        g_kw_move_known = 0;
    }
    if (strcmp(op, "set_known") == 0 && atomic_load(&g_kw_known) > 0 && atomic_fetch_sub(&g_kw_known, 1) > 0) return -EIO;
    if (strcmp(op, "set_flags") == 0 && atomic_load(&g_kw_flags) > 0 && atomic_fetch_sub(&g_kw_flags, 1) > 0) return -EIO;
    const int e = atomic_load(&g_kw_err);
    if (e == 0 || t_kw_works || strcmp(op, "put") != 0) return 0;
    atomic_fetch_add(&g_kw_tries, 1);
    if (t_kw_zone) atomic_fetch_add(&g_kw_zone_tries, 1);
    return e;
}
/* the store is full from here on (as run_room()) */
static void kw_full(bool on) {
    store_stats_t ss;
    store_stats(db_store_handle(), &ss);
    const int64_t R = (int64_t)ss.reserve_bytes;
    if (on) {
        atomic_store(&store_test_jr_floor, R);
        atomic_store(&g_room_free, R + R * 3 / 4);
        CHECK(store_checkpoint(db_store_handle()) == 0);                 /* (the free space is read at the checkpoint) */
    } else {
        atomic_store(&g_room_free, R * 8);
    }
}
static bool kw_stored(const char *zone, uint32_t serial, int ms) {
    const int64_t end = mono_ms() + ms;
    store_zone_t z;
    for (;;) {
        if (kc_rec(zone, &z) && z.state == STORE_STATE_STORED && z.serial == serial && !(z.flags & (STORE_F_NONSTORE | STORE_F_STALE))) return true;
        if (mono_ms() >= end) return false;
        snapshot_apply_db_delta();
        kc_poll(10);
    }
}
static bool kw_copy_gone(const char *zone, int ms) {
    const int64_t end = mono_ms() + ms;
    while (kc_copy_serial(zone) != 0 && mono_ms() < end) usleep(10000);
    return kc_copy_serial(zone) == 0;
}
/* the end of a transfer of an entry that the registry may not have any more: the install and the store's copy, as the transfer thread makes them (the caller holds the entry) */
static void kw_transfer_end(zone_db_entry_t *e, const char *zone, uint32_t serial) {
    const xfr_store_ops_t *xo = atomic_load(&g_xfr_ops);
    zone_image_t *img = zone_img(zone, serial);
    zone_version_t *nv = img ? zone_version_new_ext(img, dns_alloc_size(img, img->total_size), NULL, NULL) : NULL;
    CHECK(nv != NULL && xo != NULL && xo->after_refresh != NULL);
    if (!nv || !xo || !xo->after_refresh) return;
    atomic_store(&e->is_transferring, true);
    pthread_mutex_lock(&e->writer_lock);
    atomic_store(&e->serial, serial);
    atomic_store(&e->last_successful_transfer, time(NULL));
    zone_install_version(e, nv, atomic_load(&e->rcu.active), false);
    pthread_mutex_unlock(&e->writer_lock);
    t_kw_works = true;                                                   /* (the copy is written: the fault is the primary's) */
    xo->after_refresh(e, XFR_OUT_TRANSFERRED, time(NULL));
    t_kw_works = false;
    atomic_store(&e->is_transferring, false);
}

/* a primary (serial 4, 192.0.2.80) whose record is in the store, and the copy of the secondary it was before (serial 3, 192.0.2.83) that could not be deleted.  The deletes go on failing (xfr_store_test_del_fail) */
static void kw_leftover(const char *zone, int64_t s) {
    CHECK(kc_become(zone, s));
    kc_transfer(zone, 3);
    atomic_store(&xfr_store_test_del_fail, 1000000);
    kc_pri(zone, s, 3);
    kc_send_pri(kc_want(zone, 10000), s, 4);
    CHECK_MSG(kw_stored(zone, 4, 10000), "%s: the primary is not stored: %s", zone, kc_recstr(zone));
    for (int i = 0; i < 2000 && (kc_secondary(zone) == 1 || atomic_load(&xfr_store_test_del_fail) == 1000000); i++) {       /* (until the pass over the copies has failed to delete it) */
        snapshot_apply_db_delta();
        usleep(5000);
    }
    CHECK_MSG(kc_copy_serial(zone) == 3, "%s: the copy of before is not there (serial %u): the case shows nothing", zone, (unsigned)kc_copy_serial(zone));
}

static void kt_forget(const char *zone);
static void kw_review_cases(void) {
    store_zone_t z;
    if (kc_case("same-image", "the database says a zone changed and the body is the one that the store has: the write that says so in the record fails.  It is made again, the record does not stay one whose body is old")) {
        const int64_t s = kc_new("si.test.", 1);
        CHECK(attach_mem("si.test.", 5000));
        kc_pri("si.test.", s, 2);
        kc_req_t *r = kc_want("si.test.", 10000);
        CHECK_MSG(r != NULL, "the new version was not asked for");
        CHECK_MSG(kc_rec("si.test.", &z) && (z.flags & STORE_F_STALE), "%s (want STALE): the case shows nothing", kc_recstr("si.test."));
        atomic_store(&g_kw_flags, 1);
        kc_send_pri(r, s, 1);
        for (int i = 0; i < 2000 && atomic_load(&g_kw_flags) != 0; i++) usleep(5000);
        CHECK_MSG(atomic_load(&g_kw_flags) == 0, "no write of the flags of a record was made: the case shows nothing");
        atomic_store(&g_kw_flags, 0);
        const bool st = kw_stored("si.test.", 1, 20000) && kc_rec("si.test.", &z);
        const int a = kc_ask_cold("si.test.");
        printf("    after the write that failed: %s, %s\n", kc_recstr("si.test."), kc_str(a));
        CHECK_MSG(st && z.stamp_gen == 2, "the record still says that its image is old 20 s after the write that failed: %s", kc_recstr("si.test."));
        CHECK_MSG(a == 81, "si.test.: %s (want 192.0.2.81)", kc_str(a));
    }
    if (kc_case("full-store", "a primary changes while the store is full: its record keeps the image it has, a zone in memory answers with the new version, one that is not with the stored one until there is room")) {
        const int64_t s1 = kc_new("f1.test.", 1), s2 = kc_new("f2.test.", 1);
        CHECK(attach_mem("f1.test.", 5000));
        kc_pri("f1.test.", s1, 3);
        kc_pri("f2.test.", s2, 3);
        kc_req_t *r1 = kc_want("f1.test.", 10000), *r2 = kc_want("f2.test.", 10000);
        CHECK(r1 && r2 && kc_scan_over(10000));
        kw_full(true);
        kc_send_pri(r1, s1, 2);
        kc_send_pri(r2, s2, 2);
        int a;
        CHECK_MSG(kc_until("f1.test.", 82, 10000, &a), "f1: %s (want 192.0.2.82)", kc_str(a));
        kc_poll(1000);                                                   /* (f2's body comes after it on the same stream) */
        const int n1 = kc_count("f1.test."), n2 = kc_count("f2.test.");
        int w1 = 0, w2 = 0, b = 0;
        const int64_t end = mono_ms() + 4000;
        while (mono_ms() < end) {
            w1 += (a = kc_ask("f1.test.")) != 82;
            w2 += (b = kc_ask_cold("f2.test.")) != 81;
            snapshot_apply_db_delta();
            kc_poll(20);
        }
        printf("    full: f1 (in memory) %s, %s; f2 (not) %s, %s; the loader was asked %d time(s)\n", kc_str(a), kc_recstr("f1.test."), kc_str(b), kc_recstr("f2.test."),
               kc_count("f1.test.") - n1 + kc_count("f2.test.") - n2);
        CHECK_MSG(w1 == 0 && w2 == 0, "wrong answers while the store is full: f1 %d (the last %s, want 192.0.2.82), f2 %d (the last %s, want 192.0.2.81)", w1, kc_str(a), w2, kc_str(b));
        CHECK_MSG(kc_rec("f1.test.", &z) && z.state == STORE_STATE_STORED && z.serial == 1 && (z.flags & STORE_F_STALE), "f1: the image a restart has is gone: %s (want STORED, serial 1, STALE)", kc_recstr("f1.test."));
        CHECK_MSG(kc_rec("f2.test.", &z) && z.state == STORE_STATE_STORED && z.serial == 1 && (z.flags & STORE_F_STALE), "f2: the image a restart has is gone: %s (want STORED, serial 1, STALE)", kc_recstr("f2.test."));
        CHECK_MSG(!evict_zone("f1.test."), "f1: the only copy of the new version was taken out of memory");
        CHECK_MSG(kc_count("f1.test.") == n1 && kc_count("f2.test.") == n2, "the loader was asked %d time(s) while the store was full", kc_count("f1.test.") - n1 + kc_count("f2.test.") - n2);
        kw_full(false);
        kc_send_pri(kc_want("f2.test.", 20000), s2, 2);
        CHECK_MSG(kw_stored("f1.test.", 2, 20000) && kw_stored("f2.test.", 2, 20000), "with room: f1 %s, f2 %s (want STORED, serial 2)", kc_recstr("f1.test."), kc_recstr("f2.test."));
        CHECK_MSG(kc_until("f2.test.", 82, 10000, &a), "f2 with room: %s (want 192.0.2.82)", kc_str(a));
        kc_poll(300);
        kc_req_t *r = kc_open("f1.test.");                               /* (the scan may have asked before the write) */
        if (r) kc_send_pri(r, s1, 2);
        for (int i = 0; i < 2; i++) {
            const char *zn = i ? "f2.test." : "f1.test.";
            bool out = false;
            for (int k = 0; k < 300 && !out; k++) {
                snapshot_apply_db_delta();
                if (in_memory(zn)) (void)evict_zone(zn);
                out = stored_only(zn);
                if (!out) usleep(10000);
            }
            CHECK_MSG(out, "%s cannot be taken out of memory afterwards (flags %#x)", zn, (unsigned)dbreg_test_flags("default", zn));
        }
        atomic_store(&g_room_free, -1);
        atomic_store(&store_test_jr_floor, -1);
    }
    if (kc_case("full-memory", "the store is full: secondaries, catalog consumers and the root zone are asked for all the same, once each; primaries answer with what they have until there is room")) {
        static const char *const sec[3] = { "fs1.test.", "fs2.test.", "fs3.test." };
        int64_t ss[3];
        kc_req_t *r;
        int a;
        const int64_t chg = kc_new("fc3.test.", 1), still = kc_new("fc4.test.", 1), cold = kc_new("fc1.test.", 1), mem = kc_new("fc2.test.", 1), back = kc_new("fz1.test.", 1), busy = ++g_ksid, fill = ++g_ksid;
        CHECK(attach_mem("fc2.test.", 5000) && attach_mem("fc3.test.", 5000));
        CHECK(kc_become("fz1.test.", back));
        kc_transfer("fz1.test.", 3);
        kc_pri("fp2.test.", busy, 1);                                    /* (its request is answered "busy" while the store is full) */
        kc_req_t *const rb = kc_want("fp2.test.", 10000);
        kc_pri("fp1.test.", fill, 1);
        r = kc_want("fp1.test.", 10000);
        CHECK(r && rb && kc_scan_over(10000));
        const int nb = kc_count("fz1.test."), n3 = kc_count("fc3.test."), n4 = kc_count("fc4.test.");
        kw_full(true);
        kc_send_pri(r, fill, 1);                                         /* (the body that finds the store full) */
        const int64_t e0 = mono_ms() + 10000;
        while (!db_store_full() && mono_ms() < e0) kc_poll(20);
        CHECK(db_store_full());
        kc_send_busy(rb, busy);
        /* new zones */
        const int64_t fp3 = ++g_ksid;
        kc_pri("fp3.test.", fp3, 1);
        for (int i = 0; i < 3; i++) kc_change(sec[i], ss[i] = ++g_ksid, KDB_CH_UPSERT, i == 1 ? KDB_ZK_CATALOG : KDB_ZK_SECONDARY, 1, false);
        for (int i = 0; i < 3; i++) {
            r = kc_want(sec[i], 5000);
            CHECK_MSG(r != NULL, "%s is not asked for in 5 s while the store is full: %s", sec[i], kc_recstr(sec[i]));
            if (i == 2) {                                                /* (a request that fails is made again at its time) */
                kc_send_busy(r, ss[i]);
                r = kc_want(sec[i], 5000);
                CHECK_MSG(r != NULL, "%s is not asked for again in 5 s after the loader was busy", sec[i]);
            }
            kc_send_kind(r, ss[i], KC_MASTERS, i == 1 ? KDB_ZK_CATALOG : KDB_ZK_SECONDARY);
            for (int k = 0; k < 2000 && kc_secondary(sec[i]) != 1; k++) usleep(5000);
            CHECK_MSG(kc_secondary(sec[i]) == 1, "%s: entry %d (want 1), %s", sec[i], kc_secondary(sec[i]), kc_recstr(sec[i]));
        }
        const int64_t root = ++g_ksid;                                   /* (a zone that the store cannot hold) */
        kc_pri(".", root, 1);
        r = kc_want(".", 5000);
        CHECK_MSG(r != NULL, "the root zone is not asked for while the store is full");
        kc_send_busy(r, root);
        CHECK_MSG((r = kc_want(".", 5000)) != NULL, "the root zone is not asked for again in 5 s after the loader was busy");
        kc_send_busy(r, root);
        CHECK(db_recon_delete("default", root, ".") > 0);
        kt_forget(".");
        /* primaries that become secondaries: they go on answering, with the data they had */
        kc_sec("fc1.test.", cold, 4);
        kc_sec("fc2.test.", mem, 4);
        const bool f1 = kc_finish("fc1.test.", cold, 10000), f2 = kc_finish("fc2.test.", mem, 10000);
        const int a1 = kc_ask_after("fc1.test.", 5000), a2 = kc_ask_after("fc2.test.", 5000);
        CHECK_MSG(f1 && f2 && a1 == 81 && a2 == 81, "primaries that become secondaries: fc1 done %d, %s; fc2 done %d, %s (want 192.0.2.81)", f1, kc_str(a1), f2, kc_str(a2));
        /* a secondary that is to be a primary, a changed primary in memory and one that is not: nothing is read before there is room */
        kc_pri("fz1.test.", back, 5);
        kc_pri("fc3.test.", chg, 5);
        kc_pri("fc4.test.", still, 5);
        kc_poll(300);
        CHECK_MSG(kc_scan_over(5000), "the scan goes on while the store is full");
        bool on;
        const uint64_t i0 = db_ingest_fill_scan(&on);
        const int q0 = g_nkr;
        kc_poll(3000);
        const uint64_t i1 = db_ingest_fill_scan(&on);
        CHECK_MSG(db_store_full() && g_nkr == q0 && !on && i1 == i0, "full %d: %d request(s) in 3 s, the scan %d, %llu time(s) through the store (want none)", db_store_full(), g_nkr - q0, on, (unsigned long long)(i1 - i0));
        a = kc_ask("fz1.test.");
        const int a3 = kc_ask("fc3.test."), a4 = kc_ask_cold("fc4.test.");
        CHECK_MSG(a == 83 && kc_secondary("fz1.test.") == 1 && a3 == 81 && a4 == 81, "while full: fz1 %s (want 192.0.2.83), fc3 %s, fc4 %s (want 192.0.2.81)", kc_str(a), kc_str(a3), kc_str(a4));
        CHECK_MSG(kc_count("fp2.test.") == 1 && kc_count("fp3.test.") == 0 && kc_count("fz1.test.") == nb && kc_count("fc3.test.") == n3 && kc_count("fc4.test.") == n4,
                  "asked for while full: fp2 %d, fp3 %d, fz1 %d, fc3 %d, fc4 %d time(s) (want 0)", kc_count("fp2.test.") - 1, kc_count("fp3.test."), kc_count("fz1.test.") - nb, kc_count("fc3.test.") - n3, kc_count("fc4.test.") - n4);
        for (int i = 0; i < 3; i++) CHECK_MSG(kc_count(sec[i]) == (i == 2 ? 2 : 1), "%s: asked for %d time(s)", sec[i], kc_count(sec[i]));
        /* room: the primaries are read, with no entry of the database */
        kw_full(false);
        static const struct { const char *zone; uint32_t serial; } p[6] = { { "fp1.test.", 1 }, { "fp2.test.", 1 }, { "fp3.test.", 1 }, { "fz1.test.", 4 }, { "fc3.test.", 2 }, { "fc4.test.", 2 } };
        const int64_t ps[6] = { fill, busy, fp3, back, chg, still };
        const int64_t t1 = mono_ms();
        bool all = false;
        while (!all && mono_ms() - t1 < 20000) {
            kc_poll(20);
            all = true;
            for (int i = 0; i < 6; i++) {
                if ((r = kc_open(p[i].zone)) != NULL) kc_send_pri(r, ps[i], p[i].serial);
                all = kw_stored(p[i].zone, p[i].serial, 0) && all;
            }
        }
        for (int i = 0; i < 6; i++) CHECK_MSG(all || kw_stored(p[i].zone, p[i].serial, 0), "with room: %s %s", p[i].zone, kc_recstr(p[i].zone));
        CHECK_MSG(kc_until("fz1.test.", 80, 10000, &a), "fz1 with room: %s (want 192.0.2.80)", kc_str(a));
        CHECK_MSG(kc_until("fc3.test.", 82, 10000, &a), "fc3 with room: %s (want 192.0.2.82)", kc_str(a));
        CHECK_MSG(kc_until("fc4.test.", 82, 10000, &a), "fc4 with room: %s (want 192.0.2.82)", kc_str(a));
        atomic_store(&g_room_free, -1);
        atomic_store(&store_test_jr_floor, -1);
    }
    if (kc_case("full-norecord", "there is no room for a record either: changed, new and deleted zones stay as they are, the loader is told, and what it sends again is taken when there is room")) {
        const int64_t s2 = kc_new("nr2.test.", 1), s3 = kc_new("nr3.test.", 1), s4 = kc_new("nr4.test.", 1), s5 = kc_new("nr5.test.", 1), s1 = ++g_ksid, s6 = ++g_ksid, s7 = ++g_ksid;
        kc_req_t *r;
        int a;
        CHECK(attach_mem("nr2.test.", 5000) && attach_mem("nr4.test.", 5000));
        kc_pri("nr1.test.", s1, 1);
        kc_sec("nr6.test.", s6, 1);
        kc_req_t *const r1 = kc_want("nr1.test.", 10000), *const r6 = kc_want("nr6.test.", 10000);
        CHECK(r1 && r6 && kc_scan_over(10000));
        kw_full(true);
        kc_send_pri(r1, s1, 1);
        for (int i = 0; i < 2000 && !db_store_full(); i++) usleep(5000);
        CHECK(db_store_full() && kc_scan_over(10000));
        store_stats_t ss;
        store_stats(db_store_handle(), &ss);
        atomic_store(&g_room_free, (int64_t)ss.reserve_bytes / 2);       /* (below the journal's band) */
        const int64_t e0 = mono_ms() + 10000;
        do {
            kc_poll(50);
            store_stats(db_store_handle(), &ss);
        } while (ss.fs_free_bytes > ss.reserve_bytes && mono_ms() < e0);
        usleep(200000);
        kc_send_sec(r6, s6, KC_MASTERS);                                 /* (the settings of a secondary that has its record need no write) */
        for (int i = 0; i < 2000 && kc_secondary("nr6.test.") != 1; i++) usleep(5000);
        CHECK_MSG(kc_secondary("nr6.test.") == 1, "nr6, a secondary: entry %d (want 1)", kc_secondary("nr6.test."));
        kc_transfer_x("nr6.test.", 3, false);
        snapshot_apply_db_delta();
        a = kc_ask("nr6.test.");
        CHECK_MSG(a == 83, "nr6 after its transfer: %s (want 192.0.2.83)", kc_str(a));
        const int q0 = g_nkr;
        int told = 0, errs = 0;
        bool rec = false;
        int64_t e1 = 0;
        for (int turn = 0; turn < 2 || (!rec && mono_ms() < e1); turn++) {      /* (the loader sends the entries again: twice while it is full, then until they are recorded) */
            if (turn == 2) kc_poll(200);
            errs = 0;
            kc_pri("nr2.test.", s2, 2); errs += g_kserr == ENOSPC;
            kc_pri("nr3.test.", s3, 2); errs += g_kserr == ENOSPC;
            kc_sec("nr4.test.", s4, 2); errs += g_kserr == ENOSPC;
            kc_change("nr5.test.", s5, KDB_CH_DELETE, 0, 0, false); errs += g_kserr == ENOSPC;
            kc_pri("nr7.test.", s7, 1); errs += g_kserr == ENOSPC;
            rec = errs == 0;
            if (turn < 2) told += errs;
            if (turn != 1) {
                kc_poll(200);
                continue;
            }
            kc_poll(1000);
            const int a2 = kc_ask("nr2.test."), a3 = kc_ask_cold("nr3.test."), a4 = kc_ask("nr4.test."), a5 = kc_ask_cold("nr5.test."), a7 = kc_ask("nr7.test.");
            printf("    no record: changed %s, not in memory %s, to be a secondary %s, deleted %s; %d of 10 entries answered with ENOSPC, %d request(s)\n", kc_str(a2), kc_str(a3), kc_str(a4), kc_str(a5), told, g_nkr - q0);
            CHECK_MSG(told == 10, "%d of 10 batches with an entry that was not recorded were answered with ENOSPC: the loader goes past the others", told);
            CHECK_MSG(a2 == 81 && a3 == 81 && a4 == 81 && kc_secondary("nr4.test.") == 0 && a5 == 81, "nr2 %s, nr3 %s, nr4 %s (entry %d), nr5 %s: they do not answer as before (want 192.0.2.81)", kc_str(a2), kc_str(a3), kc_str(a4),
                      kc_secondary("nr4.test."), kc_str(a5));
            CHECK_MSG(!kc_rec("nr7.test.", &z) && a7 != 81 && g_nkr == q0 && kc_scan_over(5000), "nr7 %s, %s, %d request(s) while full (want none)", kc_recstr("nr7.test."), kc_str(a7), g_nkr - q0);
            kw_full(false);
            e1 = mono_ms() + 20000;
        }
        CHECK_MSG(rec, "with room %d of 5 entries cannot be recorded after 20 s", errs);
        bool all = false;
        while (!all && mono_ms() < e1 + 20000) {
            kc_poll(20);
            if ((r = kc_open("nr1.test.")) != NULL) kc_send_pri(r, s1, 1);
            if ((r = kc_open("nr2.test.")) != NULL) kc_send_pri(r, s2, 2);
            if ((r = kc_open("nr3.test.")) != NULL) kc_send_pri(r, s3, 2);
            if ((r = kc_open("nr7.test.")) != NULL) kc_send_pri(r, s7, 1);
            if ((r = kc_open("nr4.test.")) != NULL) kc_send_sec(r, s4, KC_MASTERS);
            all = kw_stored("nr1.test.", 1, 0) && kw_stored("nr2.test.", 2, 0) && kw_stored("nr3.test.", 2, 0) && kw_stored("nr7.test.", 1, 0) && kc_secondary("nr4.test.") == 1;
        }
        CHECK_MSG(all, "with room: nr1 %s, nr2 %s, nr3 %s", kc_recstr("nr1.test."), kc_recstr("nr2.test."), kc_recstr("nr3.test."));
        CHECK_MSG(all, "with room: nr7 %s, nr4 %s, entry %d (want 1)", kc_recstr("nr7.test."), kc_recstr("nr4.test."), kc_secondary("nr4.test."));
        CHECK_MSG(kc_until("nr2.test.", 82, 10000, &a), "nr2 with room: %s (want 192.0.2.82)", kc_str(a));
        CHECK_MSG(kc_until("nr3.test.", 82, 10000, &a), "nr3 with room: %s (want 192.0.2.82)", kc_str(a));
        CHECK_MSG(kc_until("nr7.test.", 81, 10000, &a), "nr7, new, with room: %s (want 192.0.2.81)", kc_str(a));
        CHECK_MSG(!kc_rec("nr5.test.", &z) && (a = kc_ask("nr5.test.")) != 81, "nr5, deleted, with room: %s, %s", kc_recstr("nr5.test."), kc_str(a));
        atomic_store(&g_room_free, -1);
        atomic_store(&store_test_jr_floor, -1);
    }
    if (kc_case("error-full", "a write fails, then the store fills up: the write that is made again does not take the stored image away")) {
        const int64_t s = kc_new("ef.test.", 1);
        CHECK(attach_mem("ef.test.", 5000));
        kc_pri("ef.test.", s, 3);
        kc_req_t *r = kc_want("ef.test.", 10000);
        CHECK(r && kc_scan_over(10000));
        atomic_store(&g_kw_err, -EIO);
        kc_send_pri(r, s, 2);
        int a;
        CHECK_MSG(kc_until("ef.test.", 82, 10000, &a), "%s (want 192.0.2.82)", kc_str(a));
        kw_full(true);
        atomic_store(&g_kw_err, 0);
        const int64_t end = mono_ms() + 10000;                           /* (until the store has refused it: the write is made again after 1, 3 seconds) */
        store_stats_t ss;
        do {
            kc_poll(50);
            store_stats(db_store_handle(), &ss);
        } while (ss.space_level != 2 && mono_ms() < end);
        a = kc_ask("ef.test.");
        printf("    EIO, then full (level %u): %s, %s\n", ss.space_level, kc_str(a), kc_recstr("ef.test."));
        CHECK_MSG(ss.space_level == 2, "the store did not refuse the write in 10 s: the case shows nothing");
        CHECK_MSG(kc_rec("ef.test.", &z) && z.state == STORE_STATE_STORED && z.serial == 1 && a == 82, "%s (want 192.0.2.82), the stored image: %s (want STORED, serial 1)", kc_str(a), kc_recstr("ef.test."));
        kw_full(false);
        CHECK_MSG(kw_stored("ef.test.", 2, 20000), "with room: %s (want STORED, serial 2)", kc_recstr("ef.test."));
        kc_poll(300);
        if ((r = kc_open("ef.test.")) != NULL) kc_send_pri(r, s, 2);
        atomic_store(&g_room_free, -1);
        atomic_store(&store_test_jr_floor, -1);
    }
    if (kc_case("not-evicted", "a primary that was not in memory changes and cannot be written: its new version, which only the memory has, is not taken out of memory")) {
        const int64_t s = kc_new("ne.test.", 1);
        kc_pri("ne.test.", s, 3);
        kc_req_t *r = kc_want("ne.test.", 10000);
        atomic_store(&g_kw_err, -EIO);
        kc_send_pri(r, s, 2);
        /* (no question before the version is here: one would bring the stored version in, and the zone would be one of the store that is in memory, whose new version was pinned before too) */
        int a = KC_DROP;
        int64_t vs = 0;
        uint32_t sr = 0;
        const int64_t end = mono_ms() + 10000;
        while (!(kc_secondary("ne.test.") == 0 && dbreg_zone_version("default", "ne.test.", &vs, &sr) && sr == 2) && mono_ms() < end) usleep(5000);
        const bool pin = (dbreg_test_flags("default", "ne.test.") & ZDIR_F_PIN) != 0;
        while ((a = kc_ask("ne.test.")) != 82 && mono_ms() < end) {
            snapshot_apply_db_delta();
            usleep(5000);
        }
        const char *why;
        const int64_t e2 = mono_ms() + 3000;                             /* (a refusal for a moment, a reader of the old snapshot or a NOTIFY that waits, says nothing) */
        while ((zone_retire_process(true), why = dbreg_test_evict_why("default", "ne.test.")) != NULL && !strstr(why, "pinned") && mono_ms() < e2) {
            snapshot_apply_db_delta();
            usleep(10000);
        }
        const bool ev = why == NULL;
        printf("    in memory with the serial %u, pinned %d; taken out: %s\n", (unsigned)sr, pin, ev ? "yes" : why);
        CHECK_MSG(a == 82, "%s (want 192.0.2.82)", kc_str(a));
        CHECK_MSG(!ev, "taken out of memory, %s, then %s", kc_recstr("ne.test."), kc_str(kc_ask("ne.test.")));
        if (ev) wait_retired();
        atomic_store(&g_kw_err, 0);
        CHECK_MSG(ev || kw_stored("ne.test.", 2, 20000), "not stored in 20 s: %s", kc_recstr("ne.test."));
    }
    if (kc_case("leftover-copy", "the copy of an earlier life as a secondary could not be deleted: it never comes back over the newer data of the primary")) {
        /* the delete is made again by itself */
        const int64_t s1 = kc_new("lo1.test.", 1);
        kw_leftover("lo1.test.", s1);
        atomic_store(&xfr_store_test_del_fail, 0);
        CHECK_MSG(kw_copy_gone("lo1.test.", 10000), "lo1: 10 s after deletes work again the copy of before is still there, serial %u", (unsigned)kc_copy_serial("lo1.test."));
        /* the zone becomes a secondary again while the copy is there, and the write of the new copy fails */
        const int64_t s2 = kc_new("lo2.test.", 1);
        kw_leftover("lo2.test.", s2);
        kc_sec("lo2.test.", s2, 4);
        kc_req_t *r = kc_want("lo2.test.", 10000);
        CHECK(r != NULL);
        atomic_store(&xfr_store_test_put_fail, 1);
        kc_send_sec(r, s2, KC_MASTERS);
        const int64_t end = mono_ms() + 3000;                            /* (a window) */
        int wrong = 0, a = 0;
        bool old = false;
        while (mono_ms() < end) {
            a = kc_ask_stored("lo2.test.");
            wrong += a != 80 && a != KC_DROP;
            old |= kc_rec("lo2.test.", &z) && (z.flags & STORE_F_NONSTORE) && kc_copy_serial("lo2.test.") == 3;
            snapshot_apply_db_delta();
            kc_poll(20);
        }
        printf("    lo2, a secondary again: %s, entry %d, %s, the copy serial %u\n", kc_str(a), kc_secondary("lo2.test."), kc_recstr("lo2.test."), (unsigned)kc_copy_serial("lo2.test."));
        CHECK_MSG(wrong == 0, "lo2: %d wrong answers, the last %s (want 192.0.2.80)", wrong, kc_str(a));
        CHECK_MSG(!old, "lo2: a restart would answer with the copy of the earlier secondary (serial 3), %s", kc_recstr("lo2.test."));
        atomic_store(&xfr_store_test_del_fail, 0);
        const bool f = kc_finish("lo2.test.", s2, 20000);
        a = kc_ask_after("lo2.test.", 10000);
        CHECK_MSG(f && a == 80 && kc_copy_serial("lo2.test.") != 3, "lo2 when deletes work again: done %d, %s (want 192.0.2.80), the copy serial %u", f, kc_str(a), (unsigned)kc_copy_serial("lo2.test."));
        atomic_store(&xfr_store_test_put_fail, 0);
        /* ... and its data is over a limit of a secondary */
        const int64_t s3 = kc_new("lo3.test.", 1);
        kw_leftover("lo3.test.", s3);
        atomic_store(&xfr_store_test_del_fail, 0);
        kc_sec("lo3.test.", s3, 4);
        r = kc_want("lo3.test.", 10000);
        CHECK(r != NULL);
        static server_config_t lcfg;                                     /* (as in the case `limit`) */
        lcfg = g_kcfg;
        lcfg.generation++;
        lcfg.zv.max_records = 1;
        lcfg.zv.set |= ZV_MAX_RECORDS;
        atomic_store_explicit(&g_config_db.active, &lcfg, memory_order_release);
        const bool f3 = kc_finish("lo3.test.", s3, 20000);
        atomic_store_explicit(&g_config_db.active, &g_kcfg, memory_order_release);
        snapshot_apply_db_delta();
        a = kc_ask("lo3.test.");
        CHECK_MSG(f3 && a != 83, "lo3: done %d, the data of the earlier secondary is served instead of the primary's: %s", f3, kc_str(a));
    }
    if (kc_case("transfer-back", "the type is changed back while the copy of the first transfer is written: a restart does not go back to the data of before the transfer")) {
        const int64_t s = kc_new("tb.test.", 1);
        atomic_store(&xfr_store_test_put_fail, 1);                       /* (the copy of the primary's data is not written: the record keeps the image) */
        CHECK(kc_become("tb.test.", s));
        atomic_store(&xfr_store_test_put_fail, 0);
        CHECK_MSG(kc_rec("tb.test.", &z) && z.state == STORE_STATE_STORED && (z.flags & STORE_F_NONSTORE), "before the transfer: %s (want STORED, NONSTORE)", kc_recstr("tb.test."));
        g_kw_move_sid = s;
        t_kw_move = "tb.test.";
        kc_transfer_x("tb.test.", 3, false);
        CHECK_MSG(t_kw_move == NULL, "the type was not changed back during the write: the case shows nothing");
        t_kw_move = NULL;
        const bool rec = kc_rec("tb.test.", &z);
        printf("    the transfer is stored (the copy serial %u), the zone answers %s, %s\n", (unsigned)kc_copy_serial("tb.test."), kc_str(kc_ask("tb.test.")), kc_recstr("tb.test."));
        CHECK_MSG(rec && z.state == STORE_STATE_KNOWN && !(z.flags & STORE_F_NONSTORE) && kc_copy_serial("tb.test.") == 3, "a restart would answer with the data of before the transfer: %s (want KNOWN), the copy serial %u (want 3)",
                  kc_recstr("tb.test."), (unsigned)kc_copy_serial("tb.test."));
        kc_pri("tb.test.", s, 6);
        kc_send_pri(kc_want("tb.test.", 10000), s, 4);
        int a;
        CHECK_MSG(kc_until("tb.test.", 80, 10000, &a) && kw_copy_gone("tb.test.", 10000), "the primary: %s (want 192.0.2.80), the copy serial %u", kc_str(a), (unsigned)kc_copy_serial("tb.test."));
    }
    if (kc_case("root-refused", "the root zone, which the store cannot name: refused settings are asked for again when the configuration changes")) {
        const int64_t s = ++g_ksid;
        kc_change(".", s, KDB_CH_UPSERT, KDB_ZK_SECONDARY, 1, false);
        kc_send_sec(kc_want(".", 10000), s, NULL);
        const int64_t end = mono_ms() + 7000;                            /* (a window: longer than the pause of a failed round) */
        const int n = kc_count(".");
        while (mono_ms() < end) kc_poll(50);
        CHECK_MSG(kc_count(".") == n && kc_secondary(".") == -1, "refused: asked for again %d time(s) in 7 s, entry %d (want -1)", kc_count(".") - n, kc_secondary("."));
        kc_req_t *r = kc_open(".");
        if (r) r->done = true;
        db_ingest_config_changed();
        r = kc_want(".", 10000);
        CHECK_MSG(r != NULL, "not asked for again in 10 s after a new configuration");
        kc_send_sec(r, s, KC_MASTERS);
        for (int i = 0; r && i < 2000 && kc_secondary(".") != 1; i++) usleep(5000);
        CHECK_MSG(!r || kc_secondary(".") == 1, "settings that can be used: entry %d (want 1)", kc_secondary("."));
        kc_change(".", s, KDB_CH_DELETE, 0, 0, false);
        snapshot_apply_db_delta();
        CHECK(kc_secondary(".") == -1);
    }
    if (kc_case("no-copies", "no copy of a secondary can be kept (the last case: it is so to the end of the process): the record keeps the only stored data of the zone")) {
        const int64_t s = kc_new("nc.test.", 1);
        xfr_store_core_off();
        atomic_store(&xfr_store_test_put_fail, 1000000);
        CHECK(kc_become("nc.test.", s));
        usleep(300000);
        CHECK_MSG(kc_rec("nc.test.", &z) && z.state == STORE_STATE_STORED && (z.flags & STORE_F_NONSTORE) && z.serial == 1, "the only stored data is gone: %s (want STORED, NONSTORE, serial 1)", kc_recstr("nc.test."));
        xfr_store_undo_kept(db_store_handle());                          /* (what the next start of such a server does, db_store_start()) */
        CHECK_MSG(kc_rec("nc.test.", &z) && z.state == STORE_STATE_STORED && !(z.flags & STORE_F_NONSTORE) && (z.flags & STORE_F_STALE) && z.serial == 1,
                  "the start of a server that keeps no copies: %s (want STORED, STALE, serial 1)", kc_recstr("nc.test."));
    }
}

/* the new zone leaves memory while the store does not take it (a reader or a queued NOTIFY may hold it for a moment); NULL, or why it cannot */
static const char *kw_leave_mem(const char *zone) {
    const char *w = "";
    for (int i = 0; i < 300 && (zone_retire_process(true), w = dbreg_test_evict_why("default", zone)) != NULL; i++) {      /* (as in evict_zone()) */
        snapshot_apply_db_delta();
        usleep(10000);
    }
    if (w && strstr(w, "still holds")) {
        static char b[200];
        int refs, retired;
        dbreg_test_holds("default", zone, &refs, &retired);
        snprintf(b, sizeof(b), "%s (%d references, %d of them on the retire stack)", w, refs, retired);
        w = b;
    }
    return w;
}
/* a query for www.<zone> as a worker takes it: it waits, the zone is asked for, and the query is answered from the body; the last octet of the address, or KC_DROP.  *req: the zone was asked for */
static int kw_ask_worker(wk_t *k, const char *zone, int64_t sid, uint32_t serial, bool *req) {
    char q[96];
    uint8_t o[1232];
    int len = 0;
    snprintf(q, sizeof(q), "www.%s", zone);
    wk_send(k, q, 1);
    CHECK_MSG(k->w.n_tx == 0 && k->table.nwait == 1, "%s is out of memory and has no body in the store: %d answer(s) at once, %d queries wait (want 0, 1)", zone, (int)k->w.n_tx, (int)k->table.nwait);
    kc_req_t *const r = kc_want(zone, 4000);                             /* (before the time of the query is up) */
    *req = r != NULL;
    kc_send_pri(r, sid, serial);
    if (!wk_wait_answer(k, o, &len, 10000) || len <= 12 || (o[3] & 0x0F) != 0) return KC_DROP;
    for (int i = 12; i + 4 <= len; i++)
        if (o[i] == 192 && o[i + 1] == 0 && o[i + 2] == 2 && o[i + 3] >= 80 && o[i + 3] <= 83) return o[i + 3];
    return KC_NODATA;
}
/* ---- zones that the store does not take, and memory-limit: the cache manager and the room on demand make the room (no dbreg_test_evict()) ---- */
static const char *g_kr_pre;                                             /* every request for a zone whose name begins so is answered at once, with this serial */
static uint32_t g_kr_serial;
static int kr_pump(int ms) {
    int n = 0;
    dbreg_sold_reap();                                                   /* (the control thread's tick in the server: what was replaced or taken out is given back) */
    (void)zone_retire_process(true);
    kc_poll(ms);
    for (int i = 0; i < g_nkr; i++)
        if (!g_kr[i].done && strncmp(g_kr[i].name, g_kr_pre, strlen(g_kr_pre)) == 0) {
            kc_send_pri(&g_kr[i], g_kr[i].sid, g_kr_serial);
            n++;
        }
    int k = 0;                                                           /* (the answered ones leave the list: it has a fixed size) */
    for (int i = 0; i < g_nkr; i++)
        if (!g_kr[i].done || strncmp(g_kr[i].name, g_kr_pre, strlen(g_kr_pre)) != 0) g_kr[k++] = g_kr[i];
    g_nkr = k;
    return n;
}
/* a query for www.<zone> as a worker takes it, answered from memory or after a read: the last octet of the address, or KC_DROP (its time, 5 s, was up) */
static int kr_ask(wk_t *k, const char *zone) {
    char q[96];
    uint8_t o[1232];
    int len = 0;
    const int64_t end = mono_ms() + 8000;
    snprintf(q, sizeof(q), "www.%s", zone);
    wk_send(k, q, 1);
    len = wk_get(k, o);
    while (len <= 0 && mono_ms() < end) {
        (void)kr_pump(1);
        if (wk_wait_answer(k, o, &len, 2)) break;
    }
    if (len <= 12 || (o[3] & 0x0F) != 0) return KC_DROP;
    for (int i = 12; i + 4 <= len; i++)
        if (o[i] == 192 && o[i + 1] == 0 && o[i + 2] == 2 && o[i + 3] >= 80 && o[i + 3] <= 83) return o[i + 3];
    return KC_NODATA;
}
static uint64_t kr_zone_size(const char *zone) {                         /* what memory-limit counts for a zone of this test */
    (void)kc_new(zone, 1);
    const uint64_t r0 = resident_bytes();
    CHECK(attach_mem(zone, 5000));
    const uint64_t r1 = resident_bytes();
    CHECK(evict_zone(zone));
    CHECK_MSG(r1 > r0, "a zone in memory counts nothing: %llu -> %llu", (unsigned long long)r0, (unsigned long long)r1);
    return r1 > r0 ? r1 - r0 : 4096;
}
/* every zone is asked for, "rounds" times; how many queries were not answered with 192.0.2.81 (it stops after three) */
static int kr_ask_all(wk_t *wk, const char *fmt, int n, int rounds, char *first, size_t flen) {
    int bad = 0;
    for (int j = 0; j < rounds * n && bad < 3; j++) {
        char zn[32];
        snprintf(zn, sizeof(zn), fmt, j % n);
        const int a = kr_ask(wk, zn);
        if (a != 81 && bad++ == 0) snprintf(first, flen, "query %d, %s: %s, %s", j + 1, zn, kc_str(a), kc_recstr(zn));
    }
    return bad;
}
static void kr_cases(void) {
    static wk_t wk;
    if (kc_case("store-room", "more new zones than memory-limit holds, and the store takes none of them (no room, a disk that fails): every query is answered, the zones leave memory by themselves and are counted once")) {
        const uint64_t size = kr_zone_size("rsize.test.");
        for (int v = 0; v < 2; v++) {
            const char *const what = v ? "EIO" : "ENOSPC", *const fmt = v ? "rmb%03d.test." : "rma%03d.test.";
            dbreg_residency_t d0, d1;
            dbreg_cache_stats_t c0, c1;
            char zn[32], first[300] = "none";
            const uint64_t r0 = resident_bytes(), limit = r0 + 12 * size;
            int n = (int)(r0 / size) + 48;
            if (n > 400) n = 400;
            uint64_t nq0, nq1, nd;
            /* (no limit yet) what the fill brought for nobody, and the store did not take, is in memory and marked to go before what queries use */
            atomic_store(&g_kw_err, v ? -EIO : -ENOSPC);
            g_kr_pre = "rg";
            g_kr_serial = 1;
            snprintf(zn, sizeof(zn), "rg%d.test.", v);
            kc_pri(zn, ++g_ksid, 1);
            for (int i = 0; i < 500 && !in_memory(zn); i++) (void)kr_pump(10);
            for (int i = 0; i < 100 && !(dbreg_test_flags("default", zn) & ZDIR_F_BGLOAD); i++) usleep(5000);
            CHECK_MSG(in_memory(zn) && (dbreg_test_flags("default", zn) & ZDIR_F_BGLOAD), "%s: a zone of the fill: in memory %d, flags %#x", what, in_memory(zn), (unsigned)dbreg_test_flags("default", zn));
            dbreg_residency(&d0);
            dbreg_cache_stats(&c0);
            dbreg_notify_stats(&nq0, &nd);
            dbreg_cache_set_limit(limit);
            atomic_store(&g_kw_err, v ? -EIO : -ENOSPC);
            g_kr_pre = v ? "rmb" : "rma";
            g_kr_serial = 1;
            int sent = 0;
            for (int i = 0; i < n; i++) {
                snprintf(zn, sizeof(zn), fmt, i);
                kc_pri(zn, ++g_ksid, 1);
                sent += kr_pump(1);
            }
            const int64_t t0 = mono_ms();
            while (sent < n && mono_ms() - t0 < 20000) sent += kr_pump(20);
            CHECK_MSG(sent >= n, "%s: %d of %d bodies were asked for", what, sent, n);
            int got = 0;                                                 /* (each has been installed: the record has its serial, and no image) */
            while (got < n && mono_ms() - t0 < 20000) {
                store_zone_t z;
                (void)kr_pump(10);
                for (got = 0; got < n; got++) {
                    snprintf(zn, sizeof(zn), fmt, got);
                    if (!kc_rec(zn, &z) || z.state != STORE_STATE_KNOWN || z.serial != 1) break;
                }
            }
            CHECK_MSG(got == n, "%s: the record of zone %d of %d is not that of its version without an image: %s", what, got, n, kc_recstr(zn));
            /* (the manager's rounds: the first fill is over the limit, and nobody asks.  A change of a zone starts the scan, which asks for the zones that have left memory since once more: until it has nothing more) */
            for (int q = 0; q < 25 && mono_ms() - t0 < 30000;) q = kr_pump(20) == 0 && resident_bytes() <= limit + limit / 10 ? q + 1 : 0;
            const uint64_t r1 = resident_bytes();
            CHECK_MSG(r1 <= limit + limit / 10, "%s: after the first fill of %d zones %llu bytes are in memory, memory-limit is %llu (a zone has %llu)", what, n, (unsigned long long)r1, (unsigned long long)limit,
                      (unsigned long long)size);
            wk_init(&wk);
            const int bad = kr_ask_all(&wk, fmt, n, 2, first, sizeof(first));
            wk_free(&wk);
            dbreg_residency(&d1);
            dbreg_cache_stats(&c1);
            printf("    %s: %d zones of %llu bytes, limit %llu (%llu in memory before): %d wrong answers; %zu zones in memory, %llu left it; the directory has %zu zones, before %zu\n", what, n,
                   (unsigned long long)size, (unsigned long long)limit, (unsigned long long)r0, bad, (size_t)d1.resident, (unsigned long long)(c1.evictions - c0.evictions), (size_t)d1.total, (size_t)d0.total);
            CHECK_MSG(bad == 0, "%s: %d queries were not answered right, the first: %s", what, bad, first);
            CHECK_MSG(c1.evictions - c0.evictions >= (uint64_t)n, "%s: %llu zones left memory in two rounds of queries for %d zones", what, (unsigned long long)(c1.evictions - c0.evictions), n);
            CHECK_MSG(d1.total == d0.total + (size_t)n, "%s: %d zones came, the directory went from %zu to %zu", what, n, (size_t)d0.total, (size_t)d1.total);
            CHECK_MSG(c1.resident <= limit + limit / 5, "%s: %llu bytes in memory, memory-limit is %llu", what, (unsigned long long)c1.resident, (unsigned long long)limit);
            /* a zone that is in memory changes, and the store does not take that either: it has no older version of it, the zone stays one that may go */
            dbreg_notify_stats(&nq1, &nd);
            CHECK_MSG(nq1 == nq0, "%s: %llu NOTIFYs for zones that came for the first time, or again in the same version", what, (unsigned long long)(nq1 - nq0));
            dbreg_cache_set_limit(0);
            snprintf(zn, sizeof(zn), fmt, 0);
            wk_init(&wk);
            CHECK(kr_ask(&wk, zn) == 81);
            wk_free(&wk);
            g_kr_serial = 2;
            kc_pri(zn, g_ksid - n + 1, 2);
            int a = 0;
            for (int i = 0; i < 500 && (a = kc_ask(zn)) != 82; i++) (void)kr_pump(10);
            const uint16_t fl = dbreg_test_flags("default", zn);
            dbreg_cache_stats(&c1);
            CHECK_MSG(a == 82 && !(fl & ZDIR_F_PIN) && c1.pinned_bytes == c0.pinned_bytes, "%s: a zone in memory, which the store has no image of, changes: %s (want 192.0.2.82), flags %#x, pinned %llu bytes (want %llu), %s", what,
                      kc_str(a), (unsigned)fl, (unsigned long long)c1.pinned_bytes, (unsigned long long)c0.pinned_bytes, kc_recstr(zn));
            atomic_store(&g_kw_err, 0);
            for (int i = 0; i < n; i++) {
                snprintf(zn, sizeof(zn), fmt, i);
                kc_change(zn, g_ksid - n + 1 + i, KDB_CH_DELETE, 0, 0, false);
            }
            snapshot_apply_db_delta();
            dbreg_residency(&d1);
            CHECK_MSG(d1.total == d0.total, "%s: the zones are deleted, the directory has %zu zones, before %zu", what, (size_t)d1.total, (size_t)d0.total);
        }
    }
    if (kc_case("store-norec", "the store takes not even the record of new zones: they are zones of the heap directory, and leave memory by themselves too")) {
        const uint64_t size = kr_zone_size("nsize.test.");
        const uint64_t r0 = resident_bytes(), limit = r0 + 12 * size;
        int n = (int)(r0 / size) + 48, made = 0;
        char zn[32], first[300] = "none";
        uint8_t dg[32];
        store_zone_t z;
        dbreg_cache_stats_t c0, c1;
        if (n > 400) n = 400;
        memset(dg, 0x5A, sizeof(dg));
        atomic_store(&g_kw_err, -EIO);
        const int64_t s0 = g_ksid + 1;
        g_ksid += n;
        for (int i = 0; i < n; i++) {                                    /* (what the answer to the lookup of a name does before the first pass has listed the zone) */
            snprintf(zn, sizeof(zn), "nr%03d.test.", i);
            zone_image_t *img = zone_img(zn, 1);
            zone_db_entry_t *ne = db_ingest_new_entry("default", zn, NULL);
            zone_version_t *nv = ne && img ? zone_version_new_ext(img, dns_alloc_size(img, img->total_size), NULL, NULL) : NULL;
            CHECK(nv != NULL);
            if (!nv) return;
            atomic_store_explicit(&ne->serial, 1, memory_order_relaxed);
            zone_install_version(ne, nv, NULL, false);
            bool sh = false;
            made += dbreg_commit("default", zn, ne, true, s0 + i, 1, dg, &sh) == 0 && !kc_rec(zn, &z) && dbreg_commit_put_err() == -EIO;
        }
        snapshot_apply_db_delta();
        CHECK_MSG(made == n, "%d of %d zones are in memory without a record", made, n);
        dbreg_cache_stats(&c0);
        dbreg_cache_set_limit(limit);
        g_kr_pre = "nr";
        g_kr_serial = 1;
        for (int i = 0; i < 500 && resident_bytes() > limit + limit / 10; i++) (void)kr_pump(10);
        CHECK_MSG(resident_bytes() <= limit + limit / 10, "%llu bytes are in memory, memory-limit is %llu", (unsigned long long)resident_bytes(), (unsigned long long)limit);
        wk_init(&wk);
        const int bad = kr_ask_all(&wk, "nr%03d.test.", n, 2, first, sizeof(first));
        wk_free(&wk);
        dbreg_cache_stats(&c1);
        printf("    %d zones without a record, limit %llu: %d wrong answers, %llu zones left memory, %llu of them for a query that waited, %llu bytes in memory\n", n, (unsigned long long)limit, bad,
               (unsigned long long)(c1.evictions - c0.evictions), (unsigned long long)(c1.room_evictions - c0.room_evictions), (unsigned long long)c1.resident);
        CHECK_MSG(c1.room_evictions > c0.room_evictions, "no zone left memory for a query that waited for room");
        CHECK_MSG(bad == 0, "%d queries were not answered right, the first: %s", bad, first);
        CHECK_MSG(c1.evictions - c0.evictions >= (uint64_t)n, "%llu zones left memory in two rounds of queries for %d zones", (unsigned long long)(c1.evictions - c0.evictions), n);
        atomic_store(&g_kw_err, 0);
        dbreg_cache_set_limit(0);
        for (int i = 0; i < n; i++) {
            snprintf(zn, sizeof(zn), "nr%03d.test.", i);
            kc_change(zn, s0 + i, KDB_CH_DELETE, 0, 0, false);
        }
        snapshot_apply_db_delta();
    }
    if (kc_case("store-pins", "many zones change and the store keeps their older versions: the new ones stay in memory, more than memory-limit, and a query for a zone out of memory is answered all the same")) {
        enum { M = 30 };
        const uint64_t size = kr_zone_size("psize.test.");
        for (int v = 0; v < 2; v++) {
            const char *const what = v ? "not in memory before, EIO" : "in memory before, ENOSPC";
            char zn[32], pn[32], on[32];
            int64_t s[M];
            dbreg_cache_stats_t cs;
            g_kr_pre = "pz";
            g_kr_serial = 1;
            for (int i = 0; i < M; i++) {
                snprintf(zn, sizeof(zn), "pz%d%02d.test.", v, i);
                s[i] = kc_new(zn, 1);
            }
            snprintf(on, sizeof(on), "po%d.test.", v);
            const int64_t so = kc_new(on, 1);
            const uint64_t r0 = resident_bytes(), limit = r0 + 12 * size;
            for (int i = 0; i < M && v == 0; i++) {
                snprintf(zn, sizeof(zn), "pz%d%02d.test.", v, i);
                CHECK(attach_mem(zn, 5000));
            }
            atomic_store(&g_kw_err, v ? -EIO : -ENOSPC);
            g_kr_serial = 2;
            for (int i = 0; i < M; i++) {
                snprintf(zn, sizeof(zn), "pz%d%02d.test.", v, i);
                kc_pri(zn, s[i], 2);
                (void)kr_pump(1);
            }
            int have = 0;
            const int64_t t0 = mono_ms();
            while (have < M && mono_ms() - t0 < 20000) {
                (void)kr_pump(20);
                snapshot_apply_db_delta();
                have = 0;
                for (int i = 0; i < M; i++) {
                    snprintf(zn, sizeof(zn), "pz%d%02d.test.", v, i);
                    have += kc_ask(zn) == 82;
                }
            }
            CHECK_MSG(have == M, "%s: %d of %d changed zones answer with the new version", what, have, M);
            dbreg_cache_set_limit(limit);
            for (int i = 0; i < 20; i++) (void)kr_pump(10);              /* (a few rounds of the manager) */
            dbreg_cache_stats(&cs);
            snprintf(pn, sizeof(pn), "pq%d.test.", v);
            const int64_t sp = ++g_ksid;
            g_kr_pre = "pq";
            g_kr_serial = 1;
            uint64_t nq0, nq1, nd;
            dbreg_notify_stats(&nq0, &nd);
            kc_pri(pn, sp, 1);
            wk_init(&wk);
            int bad = 0, a = 0;
            for (int i = 0; i < 2 && bad == 0; i++) {
                a = kr_ask(&wk, pn);
                bad += a != 81;
            }
            wk_free(&wk);
            dbreg_notify_stats(&nq1, &nd);
            CHECK_MSG(nq1 == nq0, "%s: %llu NOTIFYs for a new zone that a query brought in", what, (unsigned long long)(nq1 - nq0));
            const int b = kc_ask_cold(on);
            have = 0;
            for (int i = 0; i < M; i++) {
                snprintf(zn, sizeof(zn), "pz%d%02d.test.", v, i);
                have += kc_ask(zn) == 82;
            }
            printf("    %s: %d zones, limit %llu, pinned %llu bytes, %llu in memory: the new zone %s, the stored one %s, %d of them still answer with the new version\n", what, M, (unsigned long long)limit,
                   (unsigned long long)cs.pinned_bytes, (unsigned long long)cs.resident, kc_str(a), kc_str(b), have);
            CHECK_MSG(bad == 0, "%s: a query for a new zone while the pinned zones are over memory-limit: %s (want 192.0.2.81)", what, kc_str(a));
            CHECK_MSG(b == 81, "%s: a query for a stored zone while the pinned zones are over memory-limit: %s (want 192.0.2.81)", what, kc_str(b));
            CHECK_MSG(have == M, "%s: %d of %d changed zones stayed in memory", what, have, M);
            CHECK_MSG(cs.pinned_bytes >= M * size * 9 / 10, "%s: the pinned total is %llu bytes, %d zones of %llu are pinned", what, (unsigned long long)cs.pinned_bytes, M, (unsigned long long)size);
            atomic_store(&g_kw_err, 0);
            dbreg_cache_set_limit(0);
            for (int i = 0; i < M; i++) {
                snprintf(zn, sizeof(zn), "pz%d%02d.test.", v, i);
                kc_change(zn, s[i], KDB_CH_DELETE, 0, 0, false);
            }
            kc_change(pn, sp, KDB_CH_DELETE, 0, 0, false);
            kc_change(on, so, KDB_CH_DELETE, 0, 0, false);
            snapshot_apply_db_delta();
            dbreg_cache_stats(&cs);
            CHECK_MSG(cs.pinned_bytes == 0, "%s: the zones are deleted, the pinned total is %llu", what, (unsigned long long)cs.pinned_bytes);
        }
    }
}
/* the resident bytes that came since r0 are the secondaries', and all of them are in the pinned total */
static void ks_same(const char *what, uint64_t r0, uint64_t s0) {
    dbreg_cache_stats_t cs;
    for (int i = 0; i < 200; i++) {                                      /* (what was replaced leaves the total when nobody can read it any more) */
        dbreg_sold_reap();                                               /* (a primary whose element of the store a secondary replaced waits there until its queries are gone) */
        (void)zone_retire_process(true);
        dbreg_cache_stats(&cs);
        if (cs.resident - r0 == cs.sec_bytes - s0) break;
        usleep(5000);
    }
    printf("    %s: %llu bytes of secondaries in memory, %llu counted, %llu pinned\n", what, (unsigned long long)(cs.resident - r0), (unsigned long long)(cs.sec_bytes - s0), (unsigned long long)cs.pinned_bytes);
    CHECK_MSG(cs.resident - r0 == cs.sec_bytes - s0 && cs.pinned_bytes >= cs.sec_bytes, "%s: %llu bytes of secondaries in memory, %llu counted, %llu pinned", what, (unsigned long long)(cs.resident - r0),
              (unsigned long long)(cs.sec_bytes - s0), (unsigned long long)cs.pinned_bytes);
}
/* a new primary, which no store has yet, is asked for */
static int ks_ask_new(const char *zone) {
    static wk_t wk;
    char pre[16];
    snprintf(pre, sizeof(pre), "%.2s", zone);
    g_kr_pre = pre;
    g_kr_serial = 1;
    kc_pri(zone, ++g_ksid, 1);
    wk_init(&wk);
    const int a = kr_ask(&wk, zone);
    wk_free(&wk);
    g_kr_pre = "none";
    return a;
}
static void kt_barrier(void);
static void ks_sec_cases(void) {
    if (kc_case("store-secs", "secondaries of the database hold more than memory-limit, from the start or after their transfers grew: they stay, are counted, and a query for a primary out of memory is answered")) {
        enum { M = 40 };
        const uint64_t size = kr_zone_size("ssize.test.");
        char zn[32];
        int64_t sid[M];
        dbreg_cache_stats_t cs;
        dbreg_sold_reap();                                               /* (what earlier cases sold must not leave the total after r0 was taken) */
        (void)zone_retire_process(true);
        dbreg_cache_stats(&cs);
        const uint64_t r0 = cs.resident, s0 = cs.sec_bytes;
        g_kr_pre = "none";
        for (int i = 0; i < M; i++) {
            snprintf(zn, sizeof(zn), "xs%02d.test.", i);
            sid[i] = kc_new(zn, 1);
            CHECK(kc_become(zn, sid[i]));
        }
        ks_same("the primaries became secondaries (a copy of their data)", r0, s0);
        for (int i = 0; i < M; i++) {
            snprintf(zn, sizeof(zn), "xs%02d.test.", i);
            kc_transfer(zn, 3);
        }
        ks_same("the first transfers", r0, s0);
        dbreg_cache_stats(&cs);
        dbreg_cache_set_limit(r0 + 12 * size);
        int a = ks_ask_new("xq1.test.");
        CHECK_MSG(a == 81, "%d secondaries hold %llu bytes, memory-limit is %llu: a new primary: %s (want 192.0.2.81)", M, (unsigned long long)(cs.sec_bytes - s0), (unsigned long long)(r0 + 12 * size), kc_str(a));
        /* the limit has room for them, then each grows: no registration follows a transfer */
        const uint64_t limit = cs.resident + 12 * size;
        dbreg_cache_set_limit(limit);
        g_zone_nA = 200;
        for (int i = 0; i < M; i++) {
            snprintf(zn, sizeof(zn), "xs%02d.test.", i);
            kc_transfer(zn, 4);
        }
        g_zone_nA = 0;
        dbreg_cache_stats(&cs);
        CHECK_MSG(cs.sec_bytes > 2 * limit, "the case shows nothing: %llu bytes of secondaries, memory-limit is %llu", (unsigned long long)cs.sec_bytes, (unsigned long long)limit);
        a = ks_ask_new("xt1.test.");
        CHECK_MSG(a == 81, "the secondaries grew to %llu bytes, memory-limit is %llu: a new primary: %s (want 192.0.2.81)", (unsigned long long)cs.sec_bytes, (unsigned long long)limit, kc_str(a));
        int have = 0;
        for (int i = 0; i < M; i++) {
            snprintf(zn, sizeof(zn), "xs%02d.test.", i);
            have += kc_secondary(zn) == 1;
        }
        CHECK_MSG(have == M, "%d of %d secondaries are in memory", have, M);
        dbreg_cache_set_limit(0);
        kc_change("xq1.test.", g_ksid - 1, KDB_CH_DELETE, 0, 0, false);
        kc_change("xt1.test.", g_ksid, KDB_CH_DELETE, 0, 0, false);
        snapshot_apply_db_delta();
        ks_same("the transfers of bigger versions, with their differences", r0, s0);
        for (int i = 0; i < M; i++) {                                    /* (half of them shrink again: the difference holds what went) */
            snprintf(zn, sizeof(zn), "xs%02d.test.", i);
            if (i & 1) kc_transfer_x(zn, 5, false);
        }
        ks_same("transfers of smaller versions", r0, s0);
        kc_pri("xs00.test.", sid[0], 9);
        kc_send_pri(kc_want("xs00.test.", 10000), sid[0], 6);
        CHECK_MSG(kc_until("xs00.test.", 82, 10000, &a), "a primary again: %s (want 192.0.2.82)", kc_str(a));
        {                                                                /* (its secondaries have the version before: a NOTIFY waits for the control thread, and keeps the zone in memory) */
            char nv[64], nz[300];
            int n = 0;
            while (dbreg_notify_pop(nv, sizeof(nv), nz, sizeof(nz))) n += strcmp(nz, "xs00.test.") == 0;
            CHECK_MSG(n == 1, "a primary again, with a newer serial: %d NOTIFYs (want 1)", n);
        }
        for (int i = 0; i < 200 && in_memory("xs00.test.") && !evict_zone("xs00.test."); i++) (void)kr_pump(5);
        ks_same("one is a primary again, out of memory", r0, s0);
        for (int i = 0; i < M; i++) {
            snprintf(zn, sizeof(zn), "xs%02d.test.", i);
            kc_change(zn, sid[i], KDB_CH_DELETE, 0, 0, false);
        }
        snapshot_apply_db_delta();
        ks_same("deleted", r0, s0);
        for (int i = 0; i < 400; i++) {
            dbreg_sold_reap();
            (void)zone_retire_process(true);
            dbreg_cache_stats(&cs);
            if (cs.sec_bytes == s0) break;
            usleep(5000);
        }
        CHECK_MSG(cs.sec_bytes == s0, "deleted: %llu bytes of secondaries are still counted", (unsigned long long)(cs.sec_bytes - s0));
    }
    if (kc_case("store-notify", "a zone changes and the disk takes not even its record, or not its new image: the secondaries are told once for each version, however often it is read again")) {
        static wk_t wk;
        char v[KARIDNS_VIEW_NAME_MAX], z[256];
        uint64_t nq0, nq1, nd;
        while (dbreg_notify_pop(v, sizeof(v), z, sizeof(z))) {}
        g_kr_pre = "none";
        const int64_t s = ++g_ksid;
        atomic_store(&g_kw_err, -EIO);
        kc_pri("nf1.test.", s, 1);
        kc_send_pri(kc_want("nf1.test.", 10000), s, 1);
        int a;
        CHECK_MSG(kc_until("nf1.test.", 81, 10000, &a), "the first version: %s", kc_str(a));
        const char *w = kw_leave_mem("nf1.test.");
        CHECK_MSG(w == NULL, "the first version cannot leave memory: %s", w);
        dbreg_notify_stats(&nq0, &nd);
        for (uint32_t sr = 2; sr <= 3; sr++) {
            kc_pri("nf1.test.", s, sr);
            atomic_store(&g_kw_known, 1000000);                          /* (the new stamp was recorded; from here on no record can be written) */
            g_kr_pre = "nf1";
            g_kr_serial = sr;
            for (int i = 0; i < 4; i++) {
                wk_init(&wk);
                a = kr_ask(&wk, "nf1.test.");
                wk_free(&wk);
                CHECK_MSG(a == 80 + (int)sr, "version %u, query %d: %s, %s", (unsigned)sr, i + 1, kc_str(a), kc_recstr("nf1.test."));
                while (dbreg_notify_pop(v, sizeof(v), z, sizeof(z))) {}
                if ((w = kw_leave_mem("nf1.test.")) != NULL) CHECK_MSG(false, "version %u cannot leave memory: %s", (unsigned)sr, w);
            }
            dbreg_notify_stats(&nq1, &nd);
            store_zone_t rz;
            CHECK_MSG(kc_rec("nf1.test.", &rz) && rz.serial == 1, "the case shows nothing: %s (want serial 1)", kc_recstr("nf1.test."));
            printf("    version %u read four times with the record of version 1: %llu NOTIFY(s)\n", (unsigned)sr, (unsigned long long)(nq1 - nq0));
            CHECK_MSG(nq1 - nq0 == sr - 1, "version %u was read four times: %llu NOTIFYs since the first change (want %u)", (unsigned)sr, (unsigned long long)(nq1 - nq0), (unsigned)sr - 1);
            atomic_store(&g_kw_known, 0);
        }
        /* the disk works again: the version is stored, and is no change */
        atomic_store(&g_kw_err, 0);
        wk_init(&wk);
        a = kr_ask(&wk, "nf1.test.");
        wk_free(&wk);
        CHECK_MSG(a == 83 && kw_stored("nf1.test.", 3, 10000), "the disk works again: %s, %s", kc_str(a), kc_recstr("nf1.test."));
        dbreg_notify_stats(&nq1, &nd);
        CHECK_MSG(nq1 - nq0 == 2, "the version that was announced is stored: %llu NOTIFYs (want 2)", (unsigned long long)(nq1 - nq0));
        g_kr_pre = "none";
        /* a zone that the store has, out of memory, changes and the image of the new version cannot be written: it is served from memory, the secondaries are told at once, and not again when it is written */
        const int64_t s2 = kc_new("nf2.test.", 1);
        while (dbreg_notify_pop(v, sizeof(v), z, sizeof(z))) {}
        dbreg_notify_stats(&nq0, &nd);
        atomic_store(&g_kw_err, -EIO);
        kc_pri("nf2.test.", s2, 2);
        kc_req_t *const r2 = kc_want("nf2.test.", 10000);
        for (int i = 0; i < 400 && in_memory("nf2.test.") && !evict_zone("nf2.test."); i++) usleep(5000);      /* (the change may have brought it in: in memory, the install of the version asks for the NOTIFY) */
        CHECK_MSG(!in_memory("nf2.test."), "nf2.test. does not leave memory");
        kc_send_pri(r2, s2, 2);
        for (int i = 0; i < 1000 && !in_memory("nf2.test."); i++) usleep(10000);      /* (no query: it would attach the old version, and the new one would be an update of a zone in memory) */
        snapshot_apply_db_delta();
        a = kc_ask("nf2.test.");
        CHECK_MSG(a == 82, "the new version: %s (want 192.0.2.82)", kc_str(a));
        dbreg_notify_stats(&nq1, &nd);
        CHECK_MSG(nq1 - nq0 == 1, "a stored zone changed, the store did not take it: %llu NOTIFYs (want 1)", (unsigned long long)(nq1 - nq0));
        atomic_store(&g_kw_err, 0);
        CHECK_MSG(kw_stored("nf2.test.", 2, 15000), "the version is not written again: %s", kc_recstr("nf2.test."));
        dbreg_notify_stats(&nq1, &nd);
        CHECK_MSG(nq1 - nq0 == 1, "the version was written: %llu NOTIFYs (want 1)", (unsigned long long)(nq1 - nq0));
        (void)attach_mem("nf2.test.", 5000);
        snapshot_apply_db_delta();
        usleep(300000);
        w = dbreg_test_evict_why("default", "nf2.test.");
        CHECK_MSG(w && in_memory("nf2.test."), "the zone left memory before its NOTIFY was sent: %s", w ? w : "yes");
        printf("    with its NOTIFY queued: %s\n", w ? w : "it left memory");
        while (dbreg_notify_pop(v, sizeof(v), z, sizeof(z))) {}
        w = kw_leave_mem("nf2.test.");
        CHECK_MSG(w == NULL, "the NOTIFY is taken, the zone cannot leave memory: %s", w);
        kc_change("nf1.test.", s, KDB_CH_DELETE, 0, 0, false);
        kc_change("nf2.test.", s2, KDB_CH_DELETE, 0, 0, false);
        snapshot_apply_db_delta();
    }
    if (kc_case("store-notify0", "the disk takes neither the image of a first version nor its record, which says serial 0: the next version is a change, also when it goes to the store without an entry; what is kept of the zones goes")) {
        char v[KARIDNS_VIEW_NAME_MAX], z[256], zn[32];
        uint64_t nq0, nq1, nd;
        uint32_t rows, lost;
        store_zone_t rz;
        int64_t sid[7];
        int a;
        g_kr_pre = "none";
        /* 0: no record can be written, 1: the record is, 2, 3: as 0 with a place for one of the two, 4: as 0 and the version is written while the zone is in memory, 5: as 0 and the zone is deleted,
         * 6: as 0 and the same version goes to the store without an entry */
        for (int i = 0; i < 7; i++) {
            snprintf(zn, sizeof(zn), "nz%d.test.", i);
            if (i == 2) atomic_store(&dbreg_test_rec_told_max, 1);
            if (i == 5) atomic_store(&db_ingest_test_wr_ms, 300);        /* (the zone of 6 is tried soon: the time is that of the first write that failed since one worked) */
            sid[i] = ++g_ksid;
            atomic_store(&g_kw_known, 0);
            kc_pri(zn, sid[i], 1);
            kc_req_t *const r = kc_want(zn, 10000);
            CHECK_MSG(kc_rec(zn, &rz) && rz.serial == 0 && rz.state == STORE_STATE_KNOWN, "the case shows nothing: %s (want KNOWN, serial 0)", kc_recstr(zn));
            atomic_store(&g_kw_known, i == 1 ? 0 : 1000000);
            atomic_store(&g_kw_err, -EIO);
            kc_send_pri(r, sid[i], 1);
            CHECK_MSG(kc_until(zn, 81, 10000, &a), "%s, the first version: %s", zn, kc_str(a));
            while (dbreg_notify_pop(v, sizeof(v), z, sizeof(z))) {}
            CHECK_MSG(kc_rec(zn, &rz) && rz.serial == (i == 1 ? 1u : 0u), "%s: the case shows nothing: %s", zn, kc_recstr(zn));
            const char *const w = i < 4 || i == 6 ? kw_leave_mem(zn) : NULL;
            CHECK_MSG(w == NULL, "%s cannot leave memory: %s", zn, w);
            if (i == 2) continue;
            dbreg_test_rec_told(&rows, &lost);
            CHECK_MSG(rows == (i != 1) && lost == (i == 3), "%s: %u row(s), %u zone(s) without a place", zn, (unsigned)rows, (unsigned)lost);
            dbreg_notify_stats(&nq0, &nd);
            if (i < 4) {
                atomic_store(&g_kw_known, 0);
                atomic_store(&g_kw_err, 0);
                for (int k = i == 3 ? 2 : i; k <= i; k++) {
                    snprintf(zn, sizeof(zn), "nz%d.test.", k);
                    kc_pri(zn, sid[k], 2);
                    bool st = false;                                     /* (a write that worked lets the other zone go: it may have been asked for with the stamp before, and is then asked for again) */
                    for (const int64_t end = mono_ms() + 15000; !st && mono_ms() < end; st = kw_stored(zn, 2, 10))
                        for (kc_req_t *r2; (r2 = kc_open(zn)) != NULL;) kc_send_pri(r2, sid[k], 2);
                    CHECK_MSG(st, "%s, the second version: %s", zn, kc_recstr(zn));
                    const uint64_t want = i == 3 ? (uint64_t)k - 1 : 1;
                    for (int w2 = 0; w2 < 1000 && (dbreg_notify_stats(&nq1, &nd), nq1 - nq0 < want); w2++) usleep(5000);      /* (the registry is told a moment after the store) */
                    usleep(100000);                                      /* (... and no second one comes) */
                    dbreg_notify_stats(&nq1, &nd);
                    printf("    %s: served with serial 1, then 2, the record said %d: %llu NOTIFY(s)\n", zn, i == 1, (unsigned long long)(nq1 - nq0));
                    CHECK_MSG(nq1 - nq0 == want, "%s: %llu NOTIFYs for the second version (want %llu, 1 a zone)", zn, (unsigned long long)(nq1 - nq0), (unsigned long long)want);
                }
            } else if (i == 4) {
                atomic_store(&g_kw_known, 0);
                atomic_store(&g_kw_err, 0);
                CHECK_MSG(kw_stored(zn, 1, 15000), "%s is not written from memory: %s", zn, kc_recstr(zn));
            } else if (i == 6) {
                atomic_store(&g_kw_known, 0);
                atomic_store(&g_kw_err, 0);
                bool st = false;
                for (const int64_t end = mono_ms() + 15000; !st && mono_ms() < end; st = kw_stored(zn, 1, 10))
                    for (kc_req_t *r2; (r2 = kc_open(zn)) != NULL;) kc_send_pri(r2, sid[i], 1);
                usleep(100000);
                dbreg_notify_stats(&nq1, &nd);
                CHECK_MSG(st && !in_memory(zn) && nq1 == nq0, "%s, the same version again: %s, in memory %d, %llu NOTIFYs (want stored, 0, 0)", zn, kc_recstr(zn), in_memory(zn), (unsigned long long)(nq1 - nq0));
                atomic_store(&db_ingest_test_wr_ms, 0);
            } else {
                kc_change(zn, sid[i], KDB_CH_DELETE, 0, 0, false);
                atomic_store(&g_kw_known, 0);
                atomic_store(&g_kw_err, 0);
            }
            dbreg_test_rec_told(&rows, &lost);
            for (int k = 0; k < 400 && rows + lost; k++) {               /* (the registry is told a moment after the store) */
                usleep(5000);
                dbreg_test_rec_told(&rows, &lost);
            }
            CHECK_MSG(rows == 0 && lost == 0, "%s: %s, and %u row(s) and %u mark(s) are left", zn, i == 5 ? "deleted" : "its version is stored", (unsigned)rows, (unsigned)lost);
            atomic_store(&dbreg_test_rec_told_max, 0);
            while (dbreg_notify_pop(v, sizeof(v), z, sizeof(z))) {}
        }
        for (int i = 0; i < 7; i++) {
            if (i == 5) continue;
            snprintf(zn, sizeof(zn), "nz%d.test.", i);
            kc_change(zn, sid[i], KDB_CH_DELETE, 0, 0, false);
        }
        snapshot_apply_db_delta();
    }
    if (kc_case("store-scan", "a disk that fails, and zones that have left memory: a change of one zone reads that zone alone, one of the others is tried now and then, and all come once a write works")) {
        enum { N = 12 };
        static wk_t wk;
        char zn[32];
        int64_t sid[N], sc;
        int n_ask[N] = { 0 }, n_chg = 0, np = 0, a;
        int64_t at[32];
        const int64_t t0 = mono_ms();
        g_kr_pre = "none";
        sc = kc_new("wt.test.", 1);
        CHECK(attach_mem("wt.test.", 5000));                             /* (in memory: what it has is an older version, so it stays there) */
        atomic_store(&g_kw_err, -EIO);
        for (int i = 0; i < N; i++) {
            snprintf(zn, sizeof(zn), "ws%02d.test.", i);
            sid[i] = ++g_ksid;
            kc_pri(zn, sid[i], 1);
            kc_send_pri(kc_want(zn, 10000), sid[i], 1);
            CHECK_MSG(kc_until(zn, 81, 10000, &a), "%s: %s", zn, kc_str(a));
            const char *const w = kw_leave_mem(zn);
            CHECK_MSG(w == NULL, "%s cannot leave memory: %s", zn, w);
        }
        /* 0: the disk stays bad and one zone changes again and again; 1: nothing changes, the pauses are short; 2: a write works */
        for (int ph = 0; ph < 3; ph++) {
            if (ph == 1) {                                               /* (the pause that is on is the long one: a write that works lets all go, and they fail again) */
                atomic_store(&db_ingest_test_wr_ms, 300);
            }
            if (ph >= 1) {
                atomic_store(&g_kw_err, 0);
                const int64_t end = mono_ms() + 20000;
                int left = N;
                while (left > 0 && mono_ms() < end) {
                    kc_poll(10);
                    for (int i = 0; i < N; i++) {
                        snprintf(zn, sizeof(zn), "ws%02d.test.", i);
                        kc_req_t *const r = kc_open(zn);
                        if (!r) continue;
                        if (ph == 1) atomic_store(&g_kw_err, -EIO);      /* (it is asked for: from here on the disk is bad again) */
                        kc_send_pri(r, sid[i], 1);
                        if (ph == 1) {
                            CHECK_MSG(kc_until(zn, 81, 10000, &a), "%s: %s", zn, kc_str(a));
                            const char *const w = kw_leave_mem(zn);
                            CHECK_MSG(w == NULL, "%s cannot leave memory: %s", zn, w);
                            left--;
                        }
                    }
                    for (int i = left = ph == 1 ? left : 0; ph == 2 && i < N; i++) {
                        store_zone_t rz;
                        snprintf(zn, sizeof(zn), "ws%02d.test.", i);
                        left += !(kc_rec(zn, &rz) && rz.state == STORE_STATE_STORED);
                    }
                }
                CHECK_MSG(left == 0, "phase %d: a write worked, %d of %d zones were not asked for in 20 s", ph, left, N);
                if (ph == 2) break;
                memset(n_ask, 0, sizeof(n_ask));
            }
            const int64_t p0 = mono_ms();
            for (int k = 0; ph == 0 ? k < 5 : mono_ms() - p0 < 6000; k++) {
                if (ph == 0) kc_pri("wt.test.", sc, (uint64_t)k + 2);
                for (int q = 0; q < 15; q++) {
                    kc_poll(20);
                    kc_req_t *r = kc_open("wt.test.");
                    if (r) {
                        kc_send_pri(r, sc, (uint32_t)k + 2);
                        n_chg++;
                        q = 0;
                    }
                    for (int i = 0; i < N; i++) {
                        snprintf(zn, sizeof(zn), "ws%02d.test.", i);
                        if (!(r = kc_open(zn))) continue;
                        n_ask[i]++;
                        if (np < 32) at[np] = mono_ms();
                        np++;
                        q = 0;
                        kc_send_pri(r, sid[i], 1);
                        (void)kc_until(zn, 81, 10000, &a);
                        (void)kw_leave_mem(zn);
                    }
                }
            }
            if (ph == 0) {
                printf("    5 changes of one zone in %lld ms, %d zones out of memory: %d bodies of that zone, %d of the others\n", (long long)(mono_ms() - t0), N, n_chg, np);
                CHECK_MSG(n_chg == 5, "%d bodies of the zone that changed five times", n_chg);
                CHECK_MSG(np <= (mono_ms() - t0) / 60000, "the disk fails, one zone changed five times, and %d bodies of %d others were read in %lld ms", np, N, (long long)(mono_ms() - t0));
                wk_init(&wk);                                            /* (a query reads its zone at once) */
                g_kr_pre = "ws";
                g_kr_serial = 1;
                a = kr_ask(&wk, "ws03.test.");
                g_kr_pre = "none";
                wk_free(&wk);
                CHECK_MSG(a == 81, "a query while the disk fails: %s (want 192.0.2.81)", kc_str(a));
                (void)kw_leave_mem("ws03.test.");
                np = 0;
            } else {
                int kinds = 0;
                for (int i = 0; i < N; i++) kinds += n_ask[i] > 0;
                printf("    nothing changes for 6 s, the first pause is 300 ms: %d bodies, of %d zones; the pauses:", np, kinds);
                for (int i = 1; i < np && i < 32; i++) printf(" %lld", (long long)(at[i] - at[i - 1]));
                printf(" ms\n");
                CHECK_MSG(np >= 3 && np <= 7, "the disk fails: %d bodies in 6 s (want 3 to 7: after 300, 600, 1200, 1500, 1500 ms)", np);
                CHECK_MSG(kinds == np, "%d tries, of %d zones: one that cannot be written would keep the others away", np, kinds);
                CHECK_MSG(np < 3 || at[np < 32 ? np - 1 : 31] - at[np < 32 ? np - 2 : 30] > 1000, "the pauses do not grow");
            }
        }
        /* a write that works lets the zones go at once, the next one not before the gap is over */
        atomic_store(&db_ingest_test_wr_ms, 0);
        CHECK(kw_stored("wt.test.", 6, 15000));
        atomic_store(&db_ingest_test_wr_gap_ms, 2000);
        int64_t t_ask[3] = { 0 };
        const int64_t sg = ++g_ksid;
        atomic_store(&g_kw_err, -EIO);
        kc_pri("wg.test.", sg, 1);
        for (int k = 0; k < 3; k++) {
            kc_req_t *const r = kc_want("wg.test.", 10000);
            t_ask[k] = mono_ms();
            CHECK_MSG(r != NULL, "try %d: wg.test. is not asked for", k);
            atomic_store(&g_kw_err, -EIO);
            kc_send_pri(r, sg, 1);
            CHECK(kc_until("wg.test.", 81, 10000, &a));
            (void)kw_leave_mem("wg.test.");
            atomic_store(&g_kw_err, 0);
            kc_pri("wt.test.", sc, (uint64_t)k + 7);
            kc_send_pri(kc_want("wt.test.", 10000), sc, (uint32_t)k + 7);
            if (k == 2) CHECK_MSG(kw_stored("wt.test.", (uint32_t)k + 7, 10000), "wt.test.: %s", kc_recstr("wt.test."));
        }
        printf("    a zone that fails beside one that is written: asked for after %lld and %lld ms (gap 2000)\n", (long long)(t_ask[1] - t_ask[0]), (long long)(t_ask[2] - t_ask[1]));
        CHECK_MSG(t_ask[2] - t_ask[1] >= 1800, "a zone that cannot be written is read again %lld ms after the last time, while others are written (want 2000)", (long long)(t_ask[2] - t_ask[1]));
        atomic_store(&db_ingest_test_wr_gap_ms, 1);
        kc_send_pri(kc_want("wg.test.", 10000), sg, 1);
        CHECK_MSG(kw_stored("wg.test.", 1, 10000), "wg.test.: %s", kc_recstr("wg.test."));
        for (int i = 0; i < N; i++) {
            snprintf(zn, sizeof(zn), "ws%02d.test.", i);
            kc_change(zn, sid[i], KDB_CH_DELETE, 0, 0, false);
        }
        kc_change("wt.test.", sc, KDB_CH_DELETE, 0, 0, false);
        kc_change("wg.test.", sg, KDB_CH_DELETE, 0, 0, false);
        snapshot_apply_db_delta();
    }
    if (kc_case("store-notify1", "the serial that was announced found no place in the table, and the next version has the serial of the record again: it is a change")) {
        char v[KARIDNS_VIEW_NAME_MAX], z[256];
        uint64_t nq0, nq1, nd;
        uint32_t rows, lost, one = 1;
        int a;
        while (dbreg_notify_pop(v, sizeof(v), z, sizeof(z))) {}
        g_kr_pre = "none";
        atomic_store(&dbreg_test_rec_told_max, 1);
        (void)dbreg_test_told(1, 4000000, 1, 0, &one);                   /* (the one place is taken) */
        const int64_t s = ++g_ksid;
        atomic_store(&g_kw_err, -EIO);
        for (uint32_t sr = 1; sr <= 3; sr++) {                           /* 1: the record takes the serial, 2: it does not, 3: serial 1 once more, and the disk works */
            kc_pri("ns.test.", s, sr);
            kc_req_t *const r = kc_want("ns.test.", 10000);
            atomic_store(&g_kw_known, sr == 2 ? 1000000 : 0);
            if (sr == 3) atomic_store(&g_kw_err, 0);
            dbreg_notify_stats(&nq0, &nd);
            kc_send_pri(r, s, sr == 3 ? 1 : sr);
            CHECK_MSG(kc_until("ns.test.", sr == 2 ? 82 : 81, 10000, &a), "version %u: %s", (unsigned)sr, kc_str(a));
            for (int i = 0; i < 1000 && (dbreg_notify_stats(&nq1, &nd), nq1 == nq0 && sr > 1); i++) usleep(5000);
            dbreg_test_rec_told(&rows, &lost);
            printf("    version %u: %llu NOTIFY(s), %u mark(s), %s\n", (unsigned)sr, (unsigned long long)(nq1 - nq0), (unsigned)lost, kc_recstr("ns.test."));
            CHECK_MSG(nq1 - nq0 == (sr > 1) && lost == (sr == 2), "version %u: %llu NOTIFYs, %u marks", (unsigned)sr, (unsigned long long)(nq1 - nq0), (unsigned)lost);
            while (dbreg_notify_pop(v, sizeof(v), z, sizeof(z))) {}
            const char *const w = kw_leave_mem("ns.test.");
            CHECK_MSG(w == NULL, "version %u cannot leave memory: %s", (unsigned)sr, w);
        }
        (void)dbreg_test_told(2, 4000000, 0, 0, &one);
        atomic_store(&dbreg_test_rec_told_max, 0);
        kc_change("ns.test.", s, KDB_CH_DELETE, 0, 0, false);
        snapshot_apply_db_delta();
    }
    if (kc_case("write-holds", "the zones that the scan passes over after a failed write: each is let go once, those that are wanted no more are passed, so many in a call")) {
        enum { NW = 1100 };
        store_t *const st = db_store_handle();
        static uint32_t zid[NW + 3];
        char zn[40];
        store_meta_t m;
        uint32_t cur = 0xFFFFFFF0u;                                      /* (behind the last of them: it begins anew) */
        CHECK(kc_scan_over(10000));
        db_recon_write_release();
        memset(&m, 0, sizeof(m));
        m.source = (uint16_t)store_view_id(st, "default");
        int made = 0, held = 0;
        for (int i = 0; i < NW + 3; i++) {                               /* NW refused ones, then two that are wanted, and the memory of a secondary */
            m.source_id = 900000 + i;
            m.flags = i < NW ? STORE_F_REJECTED_NEW : i == NW + 2 ? STORE_F_NONSTORE : 0;
            const int l = snprintf(zn, sizeof(zn), "wh%04d.test", i);
            made += store_set_known(st, m.source, zn, (size_t)l, &m, &zid[i]) == 0;
            snprintf(zn, sizeof(zn), "wh%04d.test.", i);
            held += db_recon_write_hold("default", zn) && db_recon_write_held("default", zn);
        }
        CHECK_MSG(made == NW + 3 && held == NW + 2 && !db_recon_write_held("default", zn), "%d records, %d held (want %d: not the secondary)", made, held, NW + 2);
        CHECK(!db_recon_write_hold("default", "wh-none.test.") && !db_recon_write_held("default", "wh-none.test."));
        int rc[8], n = 0, got = 0;
        while (n < 8 && (rc[n++] = db_recon_write_probe(&cur)) != 0) got += rc[n - 1] == 1;
        const bool h1 = db_recon_write_held("default", "wh1100.test."), h2 = db_recon_write_held("default", "wh1101.test.");
        printf("    %d zones are held, 2 of them are wanted: %d calls, %d let go; the first call: %d\n", held, n, got, rc[0]);
        CHECK_MSG(rc[0] == 2 && got == 2 && n == 4 && !h1 && !h2, "%d calls, %d let go, the first %d (want 4, 2, 2)", n, got, rc[0]);
        CHECK(db_recon_write_hold("default", "wh1100.test.") && db_recon_write_hold("default", "wh1101.test."));
        db_recon_write_release();
        CHECK(!db_recon_write_held("default", "wh1100.test.") && !db_recon_write_held("default", "wh1101.test.") && db_recon_write_probe(&cur) == 0);
        int gone = 0;
        for (int i = 0; i < NW + 3; i++) gone += store_delete(st, zid[i]) == 0;
        CHECK(gone == NW + 3);
        const int64_t s = kc_new("whs.test.", 1);                        /* (one that was stored meanwhile is wanted no more) */
        CHECK(db_recon_write_hold("default", "whs.test.") && db_recon_write_probe(&cur) == 0 && !db_recon_write_held("default", "whs.test."));
        kc_change("whs.test.", s, KDB_CH_DELETE, 0, 0, false);
        snapshot_apply_db_delta();
    }
    if (kc_case("store-scan2", "the tries of a failing disk: the pause begins anew once no zone is left to try, and many zones that are wanted no more do not cost the one that is its turn")) {
        enum { NW = 1100 };
        store_t *const st = db_store_handle();
        static uint32_t zid[NW];
        char zn[40];
        int64_t t = 0, d[5] = { 0 };
        int a;
        CHECK(kc_scan_over(10000));
        atomic_store(&db_ingest_test_wr_ms, 600);
        g_kr_pre = "none";
        int64_t s = ++g_ksid;
        for (int k = 0; k < 2; k++) {                                    /* 0: one zone, three tries, deleted; 1: another one behind 1100 refused ones */
            snprintf(zn, sizeof(zn), "wy%d.test.", k);
            if (k == 1) {
                store_meta_t m;
                int held = 0;
                memset(&m, 0, sizeof(m));
                m.source = (uint16_t)store_view_id(st, "default");
                m.flags = STORE_F_REJECTED_NEW;
                for (int i = 0; i < NW; i++) {
                    char rn[40];
                    m.source_id = 910000 + i;
                    const int l = snprintf(rn, sizeof(rn), "wx%04d.test", i);
                    if (store_set_known(st, m.source, rn, (size_t)l, &m, &zid[i]) != 0) continue;
                    snprintf(rn, sizeof(rn), "wx%04d.test.", i);
                    held += db_recon_write_hold("default", rn);
                }
                CHECK_MSG(held == NW, "%d of %d records are held", held, NW);
                s = ++g_ksid;
            }
            kc_pri(zn, s, 1);
            kc_req_t *r = kc_want(zn, 10000);
            atomic_store(&g_kw_err, -EIO);
            for (int i = 0; i < (k ? 2 : 4); i++) {
                if (i > 0) {
                    r = kc_want(zn, 10000);
                    d[k ? 4 : i - 1] = mono_ms() - t;
                    CHECK_MSG(r != NULL, "%s, try %d: not asked for", zn, i);
                }
                kc_send_pri(r, s, 1);
                t = mono_ms();
                CHECK_MSG(kc_until(zn, 81, 10000, &a), "%s: %s", zn, kc_str(a));
                (void)kw_leave_mem(zn);
            }
            if (k == 0) {
                kc_change(zn, s, KDB_CH_DELETE, 0, 0, false);
                kc_poll(3600);                                           /* (the next try, after 3000 ms, finds none) */
                CHECK(kc_open(zn) == NULL);
            }
        }
        printf("    tried after %lld, %lld and %lld ms; another zone after that one was deleted, behind %d others: after %lld ms\n", (long long)d[0], (long long)d[1], (long long)d[2], NW, (long long)d[4]);
        CHECK_MSG(d[2] > 1800 && d[4] < 1500, "the third try came after %lld ms (want 2400), the first one of the next zone after %lld ms (want 600)", (long long)d[2], (long long)d[4]);
        atomic_store(&g_kw_err, 0);
        atomic_store(&db_ingest_test_wr_ms, 0);
        kc_change("wy1.test.", s, KDB_CH_DELETE, 0, 0, false);
        snapshot_apply_db_delta();
        for (int i = 0; i < NW; i++) (void)store_delete(st, zid[i]);
        db_recon_write_release();
    }
    if (kc_case("store-legacy", "a zone that came into memory without a record changes: its version waits for the store, but no write has failed: the scan does not pass it over")) {
        const int64_t s = ++g_ksid;
        uint8_t dg[32];
        bool sh = false;
        int a;
        memset(dg, 0x5A, sizeof(dg));
        atomic_store(&g_kw_err, -EIO);
        zone_image_t *img = zone_img("wl.test.", 1);
        zone_db_entry_t *ne = db_ingest_new_entry("default", "wl.test.", NULL);
        zone_version_t *nv = ne && img ? zone_version_new_ext(img, dns_alloc_size(img, img->total_size), NULL, NULL) : NULL;
        CHECK(nv != NULL);
        if (!nv) return;
        atomic_store_explicit(&ne->serial, 1, memory_order_relaxed);
        zone_install_version(ne, nv, NULL, false);
        CHECK(dbreg_commit("default", "wl.test.", ne, true, s, 1, dg, &sh) == 0 && dbreg_commit_put_err() == -EIO);
        atomic_store(&g_kw_err, 0);
        snapshot_apply_db_delta();
        atomic_store(&g_kw_err, -EIO);                                   /* (its write from memory fails for now, so that what is looked at stays) */
        kc_pri("wl.test.", s, 2);
        kc_send_pri(kc_want("wl.test.", 10000), s, 2);
        const bool f = kc_until("wl.test.", 82, 10000, &a), h = db_recon_write_held("default", "wl.test.");
        CHECK_MSG(f && !h, "%s (want 192.0.2.82), passed over by the scan: %d (want 0), %s", kc_str(a), h, kc_recstr("wl.test."));
        atomic_store(&g_kw_err, 0);
        CHECK_MSG(kw_stored("wl.test.", 2, 15000), "wl.test.: %s", kc_recstr("wl.test."));
        kc_change("wl.test.", s, KDB_CH_DELETE, 0, 0, false);
        snapshot_apply_db_delta();
    }
    if (kc_case("later-full", "more zones than the list of the failed requests has places: the one without a place is asked for by the next scan")) {
        const int64_t s1 = ++g_ksid, s2 = ++g_ksid, s3 = ++g_ksid;
        CHECK(kc_scan_over(10000));
        atomic_store(&db_ingest_test_later_max, 1);
        kc_pri("lu1.test.", s1, 1);
        kc_pri("lu2.test.", s2, 1);
        kc_req_t *const r1 = kc_want("lu1.test.", 10000), *const r2 = kc_want("lu2.test.", 10000);
        CHECK(r1 && r2 && kc_scan_over(10000));
        const int64_t t0 = mono_ms();
        kc_send_busy(r1, s1);
        kc_send_busy(r2, s2);
        kt_barrier();
        const int n1 = kc_count("lu1.test.");
        kc_pri("lu3.test.", s3, 1);                                      /* (a change starts the scan) */
        kc_req_t *const r3 = kc_want("lu2.test.", 10000);
        const int64_t d = mono_ms() - t0;
        printf("    two zones failed, one place: the other one is asked for after %lld ms, the first %d time(s) meanwhile\n", (long long)d, kc_count("lu1.test.") - n1);
        CHECK_MSG(r3 != NULL, "lu2.test. is not asked for in 10 s: %s", kc_recstr("lu2.test."));
        CHECK_MSG(d >= 900 || kc_count("lu1.test.") == n1, "the zone with the place was asked for after %lld ms (want its time, 1 s)", (long long)d);
        kc_send_pri(r3, s2, 1);
        kc_send_pri(kc_want("lu1.test.", 10000), s1, 1);
        kc_send_pri(kc_want("lu3.test.", 10000), s3, 1);
        CHECK_MSG(kw_stored("lu1.test.", 1, 10000) && kw_stored("lu2.test.", 1, 10000) && kw_stored("lu3.test.", 1, 10000), "%s, %s, %s", kc_recstr("lu1.test."), kc_recstr("lu2.test."), kc_recstr("lu3.test."));
        atomic_store(&db_ingest_test_later_max, 0);
        kc_change("lu1.test.", s1, KDB_CH_DELETE, 0, 0, false);
        kc_change("lu2.test.", s2, KDB_CH_DELETE, 0, 0, false);
        kc_change("lu3.test.", s3, KDB_CH_DELETE, 0, 0, false);
        snapshot_apply_db_delta();
    }
}
static void kw_cases(void) {
    kr_cases();
    ks_sec_cases();
    if (kc_case("store-new", "the store does not take the first version of a new zone: it is served from memory and can leave it (its next query reads it from the database); a zone that has an older version in the store stays")) {
        static wk_t wk;
        const int64_t s1 = ++g_ksid, s2 = kc_new("sn2.test.", 1), s3 = ++g_ksid;
        CHECK(attach_mem("sn2.test.", 5000));
        kc_pri("sn1.test.", s1, 1);
        kc_pri("sn2.test.", s2, 2);
        kc_pri("sn3.test.", s3, 1);
        kc_req_t *r1 = kc_want("sn1.test.", 10000), *r2 = kc_want("sn2.test.", 10000), *r3 = kc_want("sn3.test.", 10000);
        CHECK(r1 && r2 && r3);
        atomic_store(&g_kw_tries, 0);
        atomic_store(&g_kw_err, -EIO);
        kc_send_pri(r1, s1, 1);
        kc_send_pri(r2, s2, 2);
        kc_send_pri(r3, s3, 1);
        int a = KC_DROP, b = KC_DROP, c = KC_DROP;
        for (int i = 0; i < 1000 && (a != 81 || b != 82 || c != 81); i++) {
            snapshot_apply_db_delta();
            a = kc_ask("sn1.test.");
            b = kc_ask("sn2.test.");
            c = kc_ask("sn3.test.");
            if (a != 81 || b != 82 || c != 81) usleep(10000);
        }
        CHECK_MSG(a == 81 && b == 82 && c == 81 && atomic_load(&g_kw_tries) >= 3, "the writes fail (%d): the new zones %s, %s (want 192.0.2.81), the changed one %s (want 192.0.2.82)", atomic_load(&g_kw_tries), kc_str(a),
                  kc_str(c), kc_str(b));
        const char *w2 = dbreg_test_evict_why("default", "sn2.test."), *w1 = kw_leave_mem("sn1.test."), *w3 = kw_leave_mem("sn3.test.");
        printf("    taken out of memory: the new zones: %s, %s, the one with an older version in the store: %s\n", w1 ? w1 : "yes", w3 ? w3 : "yes", w2 ? w2 : "yes");
        CHECK_MSG(w1 == NULL && w3 == NULL, "a new zone that the store does not take cannot leave memory: %s, %s: a first fill on a disk that fails has every zone in memory", w1 ? w1 : "yes", w3 ? w3 : "yes");
        CHECK_MSG(w2 != NULL, "the only place of the new version was given up, the store has the older one");
        if (!w1) {
            /* its next query, as a worker takes it: the zone is read from the database, while the writes fail and when they work */
            bool q1 = false, q2 = false;
            wk_init(&wk);
            const int a1 = kw_ask_worker(&wk, "sn1.test.", s1, 1, &q1);
            CHECK_MSG(!dbreg_test_in_heap_index("default", "sn1.test."), "sn1 is a zone of the heap directory: the cache manager and the room on demand take out the zones of the attach table");
            CHECK_MSG(q1 && a1 == 81, "the zone that left memory, the writes fail: asked for by its next query %d (want 1), the answer %s (want 192.0.2.81), %s", q1, kc_str(a1), kc_recstr("sn1.test."));
            w1 = kw_leave_mem("sn1.test.");
            CHECK_MSG(w1 == NULL, "the second time it cannot leave memory: %s", w1);
            atomic_store(&g_kw_err, 0);
            if (!w1) {
                const int a2 = kw_ask_worker(&wk, "sn1.test.", s1, 1, &q2);
                store_zone_t z;
                const bool st = kc_rec("sn1.test.", &z) && z.state == STORE_STATE_STORED && z.serial == 1;       /* (stored by the commit that made it the answer: not a second later or more, from a memory it may have left) */
                CHECK_MSG(q2 && a2 == 81, "the zone that left memory, the writes work: asked for by its next query %d (want 1), the answer %s (want 192.0.2.81)", q2, kc_str(a2));
                CHECK_MSG(st, "the body came when the writes work, and the store does not have it when it answers: %s", kc_recstr("sn1.test."));
                bool in = true;                                          /* (its element is one of the store now, which is freed when the zone leaves memory: the index must not have it) */
                for (int i = 0; i < 500 && (in = dbreg_test_in_heap_index("default", "sn1.test.")); i++) {
                    snapshot_apply_db_delta();
                    usleep(10000);
                }
                CHECK_MSG(!in, "the zone is one of the store, and the index of the heap directory still has it");
            }
            wk_free(&wk);
        }
        atomic_store(&g_kw_err, 0);
        CHECK_MSG(kw_stored("sn1.test.", 1, 70000) && kw_stored("sn2.test.", 2, 70000), "the writes work again: %s, %s", kc_recstr("sn1.test."), kc_recstr("sn2.test."));
        /* sn3: no query asks for it, the scan does (a minute after the write that found it gone) */
        const int64_t t0 = mono_ms();
        while (!kw_stored("sn3.test.", 1, 100) && mono_ms() - t0 < 150000) kc_send_pri(kc_open("sn3.test."), s3, 1);
        printf("    the new zone that no query asked for: stored after %lld ms\n", (long long)(mono_ms() - t0));
        CHECK_MSG(kw_stored("sn3.test.", 1, 0), "the new zone that left memory and that no query asks for is not stored %lld ms after the writes work: %s", (long long)(mono_ms() - t0), kc_recstr("sn3.test."));
        for (int i = 0; i < 2; i++) {                                    /* (they are zones of the store as any other: out of memory, and back from there) */
            const char *const zn = i ? "sn3.test." : "sn1.test.";
            const int n = kc_count(zn);
            const char *const w = in_memory(zn) ? kw_leave_mem(zn) : NULL;
            const int d = w ? KC_DROP : kc_ask_cold(zn);
            kc_poll(50);
            CHECK_MSG(w == NULL && d == 81 && kc_count(zn) == n, "%s is stored: it leaves memory: %s, then %s from the store (want 192.0.2.81), asked for %d time(s) (want 0)", zn, w ? w : "yes", kc_str(d), kc_count(zn) - n);
        }
        CHECK(kc_scan_over(10000));
    }
    if (kc_case("store-write", "the store does not take the new version of a primary: it is served, the write is made again without the loader, and the zone is a zone of the store afterwards")) {
        static const struct { const char *zone, *what; bool sec, mem, full; uint32_t serial; int before; } c[4] = {
            { "sw1.test.", "a secondary that becomes a primary, EIO", true, true, false, 4, 83 }, { "sw2.test.", "a changed primary in memory, EIO", false, true, false, 2, 81 },
            { "sw3.test.", "a changed primary out of memory, EIO", false, false, false, 2, 81 }, { "sw4.test.", "a secondary that becomes a primary, the store is full", true, true, true, 4, 83 } };
        for (int i = 0; i < 4; i++) {
            const char *zn = c[i].zone;
            const int want = 80 + (int)(c[i].serial % 4);
            const int64_t s = kc_new(zn, 1);
            if (c[i].sec) {
                CHECK(kc_become(zn, s));
                kc_transfer(zn, 3);
            } else if (c[i].mem) {
                CHECK(attach_mem(zn, 5000));
            }
            kc_pri(zn, s, 3);
            kc_req_t *r = kc_want(zn, 10000);
            CHECK_MSG(r != NULL, "%s (%s): the new version was not asked for", zn, c[i].what);
            CHECK(kc_scan_over(10000));
            kc_rd_t rd;
            kc_rd_start(&rd, zn, zn);
            atomic_store(&g_kw_tries, 0);
            if (c[i].full) kw_full(true);
            else atomic_store(&g_kw_err, -EIO);
            kc_send_pri(r, s, c[i].serial);
            int a;
            CHECK_MSG(kc_until(zn, want, 10000, &a), "%s (%s): %s (want 192.0.2.%d), %s", zn, c[i].what, kc_str(a), want, kc_recstr(zn));
            const int n = kc_count(zn), t0 = atomic_load(&g_kw_tries);
            uint64_t dg0, dg1;
            store_stats_t ss;
            store_stats(db_store_handle(), &ss);
            dg0 = ss.degraded_puts;
            const int64_t end = mono_ms() + 5000;                        /* (a window: the writes after 1 and 3 seconds) */
            int wrong = 0;
            while (mono_ms() < end) {
                a = kc_ask(zn);
                wrong += a != want;
                snapshot_apply_db_delta();
                kc_poll(20);
            }
            store_stats(db_store_handle(), &ss);
            dg1 = ss.degraded_puts;
            const int tries = atomic_load(&g_kw_tries) - t0;
            printf("    %s (%s): while it fails %d answers were not 192.0.2.%d, written again %d time(s) in 5 s, the full store asked %llu time(s), the loader %d time(s); %s, the copy serial %u\n", zn, c[i].what,
                   wrong, want, tries, (unsigned long long)(dg1 - dg0), kc_count(zn) - n, kc_recstr(zn), (unsigned)kc_copy_serial(zn));
            CHECK_MSG(wrong == 0, "%s (%s): %d answers were not those of the new version while it could not be stored", zn, c[i].what, wrong);
            if (c[i].full) CHECK_MSG(dg1 - dg0 <= 2 && kc_count(zn) == n, "%s: the full store was asked %llu time(s) in 5 s, the loader %d time(s)", zn, (unsigned long long)(dg1 - dg0), kc_count(zn) - n);
            else CHECK_MSG(tries >= 1 && tries <= 4, "%s (%s): the write was made again %d time(s) in 5 s (want 1 to 4)", zn, c[i].what, tries);
            if (c[i].sec) CHECK_MSG(kc_copy_serial(zn) == 3, "%s (%s): the secondary's copy, which a restart would serve, has the serial %u (want 3)", zn, c[i].what, (unsigned)kc_copy_serial(zn));
            /* the store takes images again */
            const uint64_t ga = atomic_load(&xfr_store_test_gone_asks);
            if (c[i].full) kw_full(false);
            else atomic_store(&g_kw_err, 0);
            const bool st = kw_stored(zn, c[i].serial, 20000);
            CHECK_MSG(st, "%s (%s): not in the store 20 s after the writes work again: %s (want STORED, serial %u)", zn, c[i].what, kc_recstr(zn), (unsigned)c[i].serial);
            if (!c[i].sec) {
                kc_poll(300);                                            /* (a window) */
                CHECK_MSG(atomic_load(&xfr_store_test_gone_asks) == ga, "%s (%s): it has no copy of a secondary, and all copies of the store were looked through %llu time(s) after its version was written", zn, c[i].what,
                          (unsigned long long)(atomic_load(&xfr_store_test_gone_asks) - ga));
            }
            if (!c[i].full) CHECK_MSG(kc_count(zn) == n, "%s (%s): the loader was asked for it %d time(s)", zn, c[i].what, kc_count(zn) - n);
            else {                                                       /* (the room that is back starts the scan too, and it may have asked first: answered only now) */
                kc_poll(300);
                if ((r = kc_open(zn)) != NULL) kc_send_pri(r, s, c[i].serial);
            }
            CHECK_MSG(kc_until(zn, want, 10000, &a), "%s (%s) in the store: %s (want 192.0.2.%d)", zn, c[i].what, kc_str(a), want);
            if (c[i].sec) CHECK_MSG(kw_copy_gone(zn, 10000), "%s (%s): the secondary's copy is still there, serial %u", zn, c[i].what, (unsigned)kc_copy_serial(zn));
            kc_rd_stop(&rd);
            CHECK_MSG(atomic_load(&rd.bad) == 0, "%s (%s): %llu wrong answers, the first: %s", zn, c[i].what, (unsigned long long)atomic_load(&rd.bad), kc_str(atomic_load(&rd.first_bad)));
            /* a zone of the store as any other: it can leave memory, and comes back with the new version */
            bool out = false;
            for (int k = 0; st && k < 300 && !out; k++) {
                char nv[KARIDNS_VIEW_NAME_MAX], nz[256];
                while (dbreg_notify_pop(nv, sizeof(nv), nz, sizeof(nz))) {}      /* (the control thread's part: a zone whose NOTIFY is queued does not leave memory, and one that changed out of memory has one) */
                snapshot_apply_db_delta();
                if (in_memory(zn)) (void)evict_zone(zn);
                out = stored_only(zn);
                if (!out) usleep(10000);
            }
            CHECK_MSG(out, "%s (%s): the zone cannot be taken out of memory (flags %#x)", zn, c[i].what, (unsigned)dbreg_test_flags("default", zn));
            a = kc_ask_cold(zn);
            CHECK_MSG(a == want, "%s (%s) from the store: %s (want 192.0.2.%d)", zn, c[i].what, kc_str(a), want);
        }
        atomic_store(&g_room_free, -1);
        atomic_store(&store_test_jr_floor, -1);
    }
    if (kc_case("late-transfer", "a transfer ends after the primary has replaced the secondary: the copy stays while the primary is not in the store, and goes with it")) {
        const int64_t s = kc_new("lt1.test.", 1);
        CHECK(kc_become("lt1.test.", s));
        kc_transfer("lt1.test.", 3);
        zone_db_entry_t *old = dbreg_pin_entry("default", "lt1.test.");
        CHECK(old && old->is_secondary);
        kc_pri("lt1.test.", s, 3);
        kc_req_t *r = kc_want("lt1.test.", 10000);
        CHECK(r != NULL);
        atomic_store(&g_kw_err, -EIO);
        kc_send_pri(r, s, 4);
        int a;
        CHECK_MSG(kc_until("lt1.test.", 80, 10000, &a) && kc_secondary("lt1.test.") == 0, "the primary: %s (want 192.0.2.80), entry %d (want 0)", kc_str(a), kc_secondary("lt1.test."));
        if (old) {
            kw_transfer_end(old, "lt1.test.", 5);
            xfr_entry_release(old);
        }
        usleep(300000);                                                  /* (a pass over the copies, when one was asked for) */
        const uint32_t cs = kc_copy_serial("lt1.test.");
        printf("    the primary is not stored (%s), the transfer ended: the copy serial %u\n", kc_recstr("lt1.test."), (unsigned)cs);
        CHECK_MSG(cs == 5, "the only data of the zone on disk is gone: the copy serial %u (want 5), %s", (unsigned)cs, kc_recstr("lt1.test."));
        atomic_store(&g_kw_err, 0);
        CHECK_MSG(kw_stored("lt1.test.", 4, 20000), "not in the store 20 s after the writes work again: %s", kc_recstr("lt1.test."));
        CHECK_MSG(kw_copy_gone("lt1.test.", 10000), "the copy is still there, serial %u", (unsigned)kc_copy_serial("lt1.test."));
        /* the same with a primary that is stored: no copy is left */
        const int64_t s2 = kc_new("lt2.test.", 1);
        CHECK(kc_become("lt2.test.", s2));
        kc_transfer("lt2.test.", 3);
        old = dbreg_pin_entry("default", "lt2.test.");
        kc_pri("lt2.test.", s2, 3);
        kc_send_pri(kc_want("lt2.test.", 10000), s2, 4);
        CHECK(kw_stored("lt2.test.", 4, 10000));
        for (int i = 0; i < 1000 && kc_secondary("lt2.test.") != 0; i++) usleep(5000);       /* (the record is written before the registry has the primary) */
        if (old) {
            kw_transfer_end(old, "lt2.test.", 5);
            xfr_entry_release(old);
        }
        CHECK_MSG(kw_copy_gone("lt2.test.", 10000), "a primary that is stored, and the end of a transfer: the copy serial %u (want none)", (unsigned)kc_copy_serial("lt2.test."));
        /* a secondary, a primary, a secondary again: a refresh of the first entry that ends (it failed) after that does not write into the copy of the new one */
        const int64_t s3 = kc_new("lt3.test.", 1);
        CHECK(kc_become("lt3.test.", s3));
        kc_transfer("lt3.test.", 3);
        old = dbreg_pin_entry("default", "lt3.test.");
        kc_pri("lt3.test.", s3, 3);
        kc_send_pri(kc_want("lt3.test.", 10000), s3, 4);
        CHECK(kw_stored("lt3.test.", 4, 10000) && kw_copy_gone("lt3.test.", 10000));
        kc_sec("lt3.test.", s3, 4);
        CHECK(kc_finish("lt3.test.", s3, 20000));
        for (int i = 0; i < 1000 && kc_copy_serial("lt3.test.") != 4; i++) usleep(5000);
        const int f0 = kc_copy_failed("lt3.test.");
        zone_db_entry_t *cur = dbreg_pin_entry("default", "lt3.test.");
        CHECK_MSG(old && cur && cur != old && f0 == 0, "lt3: the entry was not replaced, or the copy has no state (failed %d, want 0), serial %u: the case shows nothing", f0, (unsigned)kc_copy_serial("lt3.test."));
        if (cur) xfr_entry_release(cur);
        if (old) {
            const xfr_store_ops_t *xo = atomic_load(&g_xfr_ops);
            if (xo && xo->after_refresh) xo->after_refresh(old, XFR_OUT_FAILED, time(NULL));
            xfr_entry_release(old);
        }
        const int f1 = kc_copy_failed("lt3.test.");
        CHECK_MSG(f1 == 0, "lt3: the refresh of the entry that was replaced is in the state of the new copy: failed %d (want 0)", f1);
    }
    if (kc_case("store-nomem", "a secondary becomes a primary, the store takes its version and there is no memory to register it: the primary is served soon after, not at the next change")) {
        const int64_t s = kc_new("sm.test.", 1);
        CHECK(kc_become("sm.test.", s));
        kc_transfer("sm.test.", 3);
        kc_pri("sm.test.", s, 3);
        kc_req_t *r = kc_want("sm.test.", 10000);
        CHECK(r != NULL && kc_scan_over(10000));
        kc_rd_t rd;
        kc_rd_start(&rd, "sm.test.", "sm.test.");
        atomic_store(&dbreg_test_store_nomem, 1);
        kc_send_pri(r, s, 4);
        for (int i = 0; i < 2000 && atomic_load(&dbreg_test_store_nomem) > 0; i++) usleep(5000);
        CHECK_MSG(atomic_exchange(&dbreg_test_store_nomem, 0) <= 0, "the commit did not come to the step without memory: the case shows nothing");
        int a;
        const bool ok = kc_until("sm.test.", 80, 10000, &a);
        kc_rd_stop(&rd);
        CHECK_MSG(ok, "10 s after the commit without memory: %s (want 192.0.2.80), entry %d, %s", kc_str(a), kc_secondary("sm.test."), kc_recstr("sm.test."));
        CHECK_MSG(atomic_load(&rd.bad) == 0, "%llu wrong answers, the first: %s", (unsigned long long)atomic_load(&rd.bad), kc_str(atomic_load(&rd.first_bad)));
        CHECK_MSG(kw_stored("sm.test.", 4, 10000) && kw_copy_gone("sm.test.", 10000), "afterwards: %s, the copy serial %u", kc_recstr("sm.test."), (unsigned)kc_copy_serial("sm.test."));
    }
    if (kc_case("late-catalog", "a catalog zone is deleted, or changes again, while its new settings are on their way")) {
        for (int i = 0; i < 2; i++) {
            const char *zn = i ? "cz2.test." : "cz1.test.";
            const int64_t s = ++g_ksid;
            store_zone_t z;
            kc_change(zn, s, KDB_CH_UPSERT, KDB_ZK_CATALOG, 1, false);
            kc_send_kind(kc_want(zn, 10000), s, KC_MASTERS, KDB_ZK_CATALOG);
            for (int k = 0; k < 2000 && kc_secondary(zn) != 1; k++) usleep(5000);
            CHECK_MSG(kc_secondary(zn) == 1, "%s: no catalog zone, entry %d, %s", zn, kc_secondary(zn), kc_recstr(zn));
            kc_change(zn, s, KDB_CH_UPSERT, KDB_ZK_CATALOG, 2, false);
            kc_req_t *r = kc_want(zn, 10000);
            CHECK_MSG(r != NULL, "%s: the new settings were not asked for", zn);
            if (i == 0) {
                kc_change(zn, s, KDB_CH_DELETE, 0, 0, false);
                kc_send_kind(r, s, KC_MASTERS, KDB_ZK_CATALOG);
                (void)kc_new("czo.test.", 1);                            /* (a body after it on the same stream) */
                CHECK_MSG(kc_secondary(zn) == -1 && !kc_rec(zn, &z), "the late settings brought the deleted catalog zone back: entry %d (want -1), %s", kc_secondary(zn), kc_recstr(zn));
            } else {
                kc_change(zn, s, KDB_CH_UPSERT, KDB_ZK_CATALOG, 3, false);
                CHECK(kc_scan_over(10000));
                kc_send_kind(r, s, KC_MASTERS, KDB_ZK_CATALOG);          /* (read before the second change) */
                kc_req_t *r2 = kc_want(zn, 20000);
                CHECK_MSG(r2 != NULL, "%s: newer settings were not asked for in 20 s, %s", zn, kc_recstr(zn));
                kc_send_kind(r2, s, KC_MASTERS, KDB_ZK_CATALOG);
                const int n = kc_count(zn);
                kc_poll(3000);                                           /* (a window) */
                CHECK_MSG(kc_secondary(zn) == 1 && kc_count(zn) == n, "%s: entry %d (want 1), asked for %d more time(s)", zn, kc_secondary(zn), kc_count(zn) - n);
            }
        }
    }
}

/* what is asked of the loader, and what becomes of an answer that comes late, once a zone is a secondary or a request has failed */
/* the case `deleted-look`: the zone goes as by the reconcile thread, and what the registry and the retired snapshots held of it is given back, on the ingest thread, between the look at the entry and its use */
static const char *g_klk_zone;                                           /* (set before the hook is, read by the hook) */
static int64_t g_klk_sid;
static _Atomic int g_klk_held, g_klk_deleted;
static void kc_look_hook(zone_db_entry_t *e) {
    if (strcmp(e->domain, g_klk_zone) != 0 || atomic_exchange(&g_klk_deleted, 0) != -1) return;
    atomic_store(&g_klk_held, (int)atomic_load(&e->active_axfr));
    const int r = dbreg_delete("default", g_klk_zone, g_klk_sid);
    for (int i = 0; i < 3; i++) {
        snapshot_apply_db_delta();
        gc_snapshot_wait_idle();
        wait_retired();
    }
    atomic_store(&g_klk_deleted, r);
}

static void kc_late_cases(void) {
    store_zone_t z;
    if (kc_case("native", "a secondary becomes a primary (SLAVE -> NATIVE): it answers with the data it has until the new body is here, and that is stored")) {
        for (int i = 0; i < 2; i++) {                                    /* 0: no transfer has come yet, 1: one has */
            const char *zn = i ? "na2.test." : "na1.test.";
            const int have = i ? 83 : 81;
            const int64_t s = kc_new(zn, 1);
            CHECK(kc_become(zn, s));
            if (i) kc_transfer(zn, 3);
            kc_rd_t rd;
            kc_rd_start(&rd, zn, zn);
            kc_pri(zn, s, 3);
            kc_req_t *r = kc_want(zn, 10000);
            CHECK_MSG(r != NULL, "%s: the body of the primary was not asked for, %s", zn, kc_recstr(zn));
            const int64_t end = mono_ms() + 500;
            int a = have;
            while (a == have && mono_ms() < end) {                       /* (a window between the change and the body) */
                snapshot_apply_db_delta();
                a = kc_ask(zn);
                usleep(5000);
            }
            CHECK_MSG(a == have, "%s between the change and the body: %s (want 192.0.2.%d), %s", zn, kc_str(a), have, kc_recstr(zn));
            kc_send_pri(r, s, 4);
            int b;
            const bool ok = kc_until(zn, 80, 10000, &b);
            kc_rd_stop(&rd);
            CHECK_MSG(ok && kc_secondary(zn) == 0, "%s with the new body: %s (want 192.0.2.80), entry %d (want 0)", zn, kc_str(b), kc_secondary(zn));
            CHECK_MSG(atomic_load(&rd.bad) == 0 && atomic_load(&rd.dropped) == 0, "%s: %llu wrong answers (the first: %s), %llu without an answer", zn, (unsigned long long)atomic_load(&rd.bad),
                      kc_str(atomic_load(&rd.first_bad)), (unsigned long long)atomic_load(&rd.dropped));
            /* the new version is in the store: a restart with the database down has it, and nothing asks for it again.  The commit that made it the answer stored it: it is not waited for (a version that is
             * only written again, a second later or more, would be lost by a crash until then) */
            const bool st = kc_rec(zn, &z) && z.state == STORE_STATE_STORED && z.serial == 4 && !(z.flags & (STORE_F_NONSTORE | STORE_F_STALE));
            CHECK_MSG(st, "%s: the new primary answers and is not stored: %s (want STORED, serial 4)", zn, kc_recstr(zn));
            const int n = kc_count(zn);
            kc_other(i ? "nao2.test." : "nao1.test.", "after the change to a primary");
            CHECK(kc_scan_over(10000));
            kc_poll(300);
            CHECK_MSG(kc_count(zn) == n, "%s: the body that is here was asked for again (%d time(s)) when another zone changed", zn, kc_count(zn) - n);
        }
    }
    if (kc_case("failed", "a body that the loader was too busy for, or did not send in time, is asked for again when the scan is over too")) {
        static const struct { const char *zone, *what; bool sec, tmo; } c[4] = {
            { "fb1.test.", "a changed primary, busy", false, false }, { "fb2.test.", "a primary that becomes a secondary, busy", true, false },
            { "fb3.test.", "a changed primary, no answer in time", false, true }, { "fb4.test.", "a primary that becomes a secondary, no answer in time", true, true } };
        for (int i = 0; i < 4; i++) {
            const int64_t s = kc_new(c[i].zone, 1), was = g_ing_fetch_timeout_ms;
            CHECK(kc_scan_over(10000));
            if (c[i].tmo) g_ing_fetch_timeout_ms = 8000;
            const bool has_gone = &g_ing_fetch_gone_ms != NULL;
            const int64_t was_gone = has_gone ? atomic_load(&g_ing_fetch_gone_ms) : 0;
            if (has_gone && c[i].tmo) g_ing_fetch_gone_ms = 8000;
            kc_change(c[i].zone, s, KDB_CH_UPSERT, c[i].sec ? KDB_ZK_SECONDARY : KDB_ZK_PRIMARY, 2, false);
            kc_req_t *r = kc_want(c[i].zone, 10000);
            CHECK_MSG(r != NULL, "%s: the new version was not asked for", c[i].zone);
            const bool over = kc_scan_over(6000);                        /* (before the time of the request is up) */
            const int n = kc_count(c[i].zone);
            if (c[i].tmo) {
                if (r) r->done = true;                                   /* (never answered) */
            } else {
                kc_send_busy(r, s);
            }
            kc_req_t *r2 = kc_want(c[i].zone, 20000);
            g_ing_fetch_timeout_ms = was;
            if (has_gone) g_ing_fetch_gone_ms = was_gone;
            printf("    %s (%s): the scan was over before the failure %d, asked for again %d time(s)\n", c[i].zone, c[i].what, over, kc_count(c[i].zone) - n);
            CHECK_MSG(over, "%s: the scan did not end while the request was on its way: the case shows nothing", c[i].zone);
            CHECK_MSG(r2 != NULL, "%s (%s): not asked for again in 20 s, %s", c[i].zone, c[i].what, kc_recstr(c[i].zone));
            if (!r2) continue;
            int b;
            if (c[i].sec) {
                CHECK(kc_finish(c[i].zone, s, 20000));
                b = kc_ask_after(c[i].zone, 10000);
                CHECK_MSG(b == 81, "%s: %s (want 192.0.2.81)", c[i].zone, kc_str(b));
            } else {
                kc_send_pri(r2, s, 2);
                CHECK_MSG(kc_until(c[i].zone, 82, 10000, &b), "%s: %s (want 192.0.2.82), %s", c[i].zone, kc_str(b), kc_recstr(c[i].zone));
            }
        }
    }
    if (kc_case("late-deleted", "a zone that is a secondary is deleted while its new settings are on their way: they do not bring it back")) {
        const int64_t s = kc_new("ldl.test.", 1);
        CHECK(kc_become("ldl.test.", s));
        kc_transfer("ldl.test.", 3);
        kc_sec("ldl.test.", s, 3);
        kc_req_t *r = kc_want("ldl.test.", 10000);
        CHECK_MSG(r != NULL, "the new settings were not asked for");
        kc_change("ldl.test.", s, KDB_CH_DELETE, 0, 0, false);
        snapshot_apply_db_delta();
        const int k0 = kc_secondary("ldl.test."), a0 = kc_ask("ldl.test.");
        CHECK_MSG(k0 == -1 && a0 == -5, "deleted: entry %d (want -1), %s (want REFUSED)", k0, kc_str(a0));
        kc_send_sec(r, s, KC_MASTERS);
        (void)kc_new("ldo.test.", 1);                                    /* (a body after it on the same stream: the settings have been worked on) */
        snapshot_apply_db_delta();
        const int k = kc_secondary("ldl.test."), a = kc_ask("ldl.test.");
        CHECK_MSG(k == -1 && a == -5 && !kc_rec("ldl.test.", &z), "the late settings brought the deleted zone back: entry %d (want -1), %s (want REFUSED), %s", k, kc_str(a), kc_recstr("ldl.test."));
    }
    if (kc_case("deleted-look", "a zone that is a secondary is deleted between the look at its entry and the use of it: the entry is held, its memory is not given back (AddressSanitizer says it if it is)")) {
        const int64_t s = kc_new("dlk.test.", 1);
        CHECK(kc_become("dlk.test.", s));
        kc_transfer("dlk.test.", 3);
        kc_sec("dlk.test.", s, 3);
        kc_req_t *r = kc_want("dlk.test.", 10000);
        CHECK_MSG(r != NULL, "the new settings were not asked for");
        g_klk_zone = "dlk.test.";
        g_klk_sid = s;
        atomic_store(&g_klk_held, -1);
        atomic_store(&g_klk_deleted, -1);
        atomic_store(&db_ingest_test_sec_look_hook, kc_look_hook);
        kc_send_sec(r, s, KC_MASTERS);
        (void)kc_new("dlo.test.", 1);                                    /* (a body after it on the same stream: the settings have been worked on) */
        atomic_store(&db_ingest_test_sec_look_hook, NULL);
        snapshot_apply_db_delta();
        const int held = atomic_load(&g_klk_held), del = atomic_load(&g_klk_deleted), k = kc_secondary("dlk.test."), a = kc_ask("dlk.test.");
        CHECK_MSG(del == 1, "the zone was not deleted in the window (%d): the case shows nothing", del);
        CHECK_MSG(held > 0, "nothing holds the entry while its settings are applied (holds %d, want 1)", held);
        CHECK_MSG(k == -1 && a == -5 && !kc_rec("dlk.test.", &z), "the deleted zone is there: entry %d (want -1), %s (want REFUSED), %s", k, kc_str(a), kc_recstr("dlk.test."));
        for (int i = 0; i < g_nkz; i++)
            if (strcmp(g_kz[i].name, "dlk.test.") == 0) { g_kz[i] = g_kz[--g_nkz]; break; }      /* (the database of the test does not have it either) */
    }
    if (kc_case("late-changed", "a zone that is a secondary changes again (to a primary, or its settings) while its settings are on their way: the version of the database is asked for")) {
        for (int i = 0; i < 2; i++) {
            const char *zn = i ? "lc2.test." : "lc1.test.", *what = i ? "newer settings" : "a primary now";
            const int64_t s = kc_new(zn, 1);
            CHECK(kc_become(zn, s));
            kc_transfer(zn, 3);
            kc_sec(zn, s, 3);
            kc_req_t *r = kc_want(zn, 10000);
            CHECK_MSG(r != NULL, "%s: the new settings were not asked for", zn);
            if (i) kc_sec(zn, s, 4);
            else kc_pri(zn, s, 4);
            CHECK(kc_scan_over(10000));
            kc_send_sec(r, s, KC_MASTERS);                               /* (read before the second change) */
            kc_req_t *r2 = kc_want(zn, 20000);
            CHECK_MSG(r2 != NULL, "%s (%s): not asked for again in 20 s, entry %d, %s", zn, what, kc_secondary(zn), kc_recstr(zn));
            const int a = kc_ask(zn);
            CHECK_MSG(a == 83, "%s (%s) meanwhile: %s (want 192.0.2.83)", zn, what, kc_str(a));
            if (!r2) continue;
            if (i) {
                kc_send_sec(r2, s, KC_MASTERS);
            } else {
                int b;
                kc_send_pri(r2, s, 4);
                CHECK_MSG(kc_until(zn, 80, 10000, &b) && kc_secondary(zn) == 0, "%s: %s (want 192.0.2.80), entry %d (want 0)", zn, kc_str(b), kc_secondary(zn));
            }
        }
    }
    if (kc_case("refused-pri", "the settings, or the body, of a changed primary are refused by the Backend: it goes on as it was, is not polled, and is asked for again when the configuration changes")) {
        for (int i = 0; i < 2; i++) {                                    /* 0: the settings, 1: the image */
            const char *zn = i ? "rp2.test." : "rp1.test.", *what = i ? "the body" : "the settings";
            const int64_t s = kc_new(zn, 1);
            kc_pri(zn, s, 2);
            kc_req_t *r = kc_want(zn, 10000);
            CHECK_MSG(r != NULL, "%s: the new version was not asked for", zn);
            const int n = kc_count(zn);
            const int64_t end = mono_ms() + 13000;                       /* (a window: more than two pauses of a failed round, 5 s) */
            bool on = true;
            while (mono_ms() < end) {                                    /* (every request is answered the same: refused) */
                if ((r = kc_open(zn)) != NULL) {
                    if (i) {
                        r->done = true;
                        send_bad_zone(g_kf[0], &g_ke, zn, 2, r->id, s);
                    } else {
                        kc_send_pri_bad(r, s, 2);
                    }
                }
                kc_poll(50);
            }
            (void)db_ingest_fill_scan(&on);
            const int m = kc_count(zn) - n, a = kc_ask_cold(zn);
            printf("    %s, %s refused: asked for again %d time(s) in 13 s, the scan of the store on %d, %s, %s\n", zn, what, m, on, kc_str(a), kc_recstr(zn));
            CHECK_MSG(a == 81, "%s: %s (want 192.0.2.81)", zn, kc_str(a));
            CHECK_MSG(m == 0 && !on, "%s: %s refused is polled: asked for again %d time(s) in 13 s, the scan of the store on %d", zn, what, m, on);
            if (i) continue;                                             /* (this image is refused whatever the configuration says; one over a limit: the case `limit-raised`) */
            db_ingest_config_changed();
            kc_req_t *r2 = kc_want(zn, 10000);
            CHECK_MSG(r2 != NULL, "%s: not asked for again after a new configuration", zn);
            kc_send_pri(r2, s, 2);
            int b;
            CHECK_MSG(kc_until(zn, 82, 10000, &b), "%s with settings that can be used: %s (want 192.0.2.82)", zn, kc_str(b));
        }
    }
}

/* `karictl reload <zone>` while the database cannot be read: the answer comes on the loader's first stream */
static bool ku_reload(const char *zone, bool not_read, db_reload_result_t *rr) {
    kdb_msg_t m;
    const uint64_t id = db_ingest_reload(false, "default", zone, false);
    bool got = false;
    while (id && !got && ch_next(&g_kmain, &m, ANSWER_WAIT_MS)) got = m.type == KDB_T_RELOAD_REQ && m.u.reload_req.request_id == id;
    CHECK_MSG(got, "the loader was not asked to reload %s", zone);
    if (!got) return false;
    p_batch_begin(g_ka[0], &g_ke, g_kbid, KDB_BATCH_ZONE, id);
    kdb_enc_begin(&g_ke, KDB_T_ZONE_FAILED);
    kdb_enc_u16(&g_ke, 1, 0); kdb_enc_name(&g_ke, 2, zone); kdb_enc_i64(&g_ke, 3, 0); kdb_enc_str(&g_ke, 4, "test: the database is away");
    if (not_read) kdb_enc_u8(&g_ke, 6, 1);
    kdb_enc_end(&g_ke);
    ch_send(g_ka[0], &g_ke);
    kdb_enc_begin(&g_ke, KDB_T_BATCH_END);
    kdb_enc_u64(&g_ke, 1, g_kbid++); kdb_enc_u32(&g_ke, 2, 0); kdb_enc_u32(&g_ke, 3, 1); kdb_enc_u32(&g_ke, 4, 0);
    kdb_enc_end(&g_ke);
    ch_send(g_ka[0], &g_ke);
    return kc_reload_result(rr);
}
static bool ku_marked(const char *zone) {
    store_zone_t z;
    return kc_rec(zone, &z) && (z.flags & STORE_F_REJECTED_NEW);
}

/* the database cannot be read for a while: no verdict on a zone */
/* the zones that may be asked for in ms milliseconds after the view was found away: one after 1, 3, 7, 15 ... seconds (pauses of 1, 2, 4, 8 ...), and one more for what the look itself is late */
static int ku_probes(int64_t ms) {
    int n = 1;
    for (int64_t at = 1000, step = 2000; at <= ms; at += step, step *= 2) n++;
    return n;
}
/* the database is away: every request that is open fails, of any zone (one that another case left, too) */
static void ku_fail_open(void) {
    for (int i = 0; i < g_nkr; i++)
        if (!g_kr[i].done) kc_send_failed(&g_kr[i], true);
}
/* the next of the n zones that is asked for (more often than n0[] says, which is set anew); -1: none in ms */
static int ku_next(char (*zn)[32], int n, int *n0, int ms) {
    const int64_t end = mono_ms() + ms;
    for (;;) {
        for (int i = 0; i < n; i++)
            if (kc_count(zn[i]) > n0[i]) {
                n0[i] = kc_count(zn[i]);
                return i;
            }
        if (mono_ms() >= end) return -1;
        kc_poll(20);
    }
}
static void ku_cases(void) {
    store_zone_t z;
    if (kc_case("unread", "the loader could not read the database for a body, or for the settings of a secondary: the zone is not marked as refused and is asked for again; one that the database has without an SOA is marked")) {
        for (int i = 0; i < 2; i++) {
            const char *zn = i ? "ur2s.test." : "ur1p.test.";
            const int64_t s = kc_new(zn, 1);
            CHECK(kc_scan_over(10000));
            kc_change(zn, s, KDB_CH_UPSERT, i ? KDB_ZK_SECONDARY : KDB_ZK_PRIMARY, 2, false);
            kc_req_t *r = NULL;
            for (int t = 0; t < 3; t++) {                                /* (asked for again after 1 and 2 seconds) */
                r = kc_want(zn, 20000);
                CHECK_MSG(r != NULL, "%s: not asked for (try %d), %s", zn, t, kc_recstr(zn));
                if (t < 2) kc_send_failed(r, true);
            }
            const int a = kc_ask_cold(zn);
            CHECK_MSG(a == 81 && !ku_marked(zn), "%s after two reads that failed: %s (want 192.0.2.81), %s", zn, kc_str(a), kc_recstr(zn));
            if (i) {
                kc_send_sec(r, s, KC_MASTERS);
                CHECK(kc_finish(zn, s, 20000));
                const int n = kc_count(zn);
                const int64_t so = g_ksid + 1;
                kc_other("ur2o.test.", "after a secondary whose settings could not be read at first");      /* (the scan goes through the store once more) */
                CHECK(kc_scan_over(10000));
                kc_poll(300);
                CHECK_MSG(kc_count(zn) == n, "%s: its settings have been read and were asked for %d more time(s)", zn, kc_count(zn) - n);
                kc_change("ur2o.test.", so, KDB_CH_DELETE, 0, 0, false);      /* (the table of the test's database has few places) */
                /* newer settings of the secondary it is now: no handover says that they have been read */
                kc_sec(zn, s, 3);
                r = kc_want(zn, 10000);
                CHECK(r != NULL);
                kc_send_failed(r, true);
                r = kc_want(zn, 20000);
                CHECK_MSG(r != NULL, "%s: newer settings that could not be read are not asked for again", zn);
                kc_send_sec(r, s, KC_MASTERS);
                kc_poll(500);
                const int n3 = kc_count(zn);
                const int64_t so3 = g_ksid + 1;
                kc_other("ur2q.test.", "after newer settings that could not be read at first");
                CHECK(kc_scan_over(10000));
                kc_poll(300);
                CHECK_MSG(kc_count(zn) == n3, "%s: its newer settings have been read and were asked for %d more time(s)", zn, kc_count(zn) - n3);
                kc_change("ur2q.test.", so3, KDB_CH_DELETE, 0, 0, false);
            } else {
                int b;
                kc_send_pri(r, s, 2);
                CHECK_MSG(kc_until(zn, 82, 10000, &b), "%s: %s (want 192.0.2.82), %s", zn, kc_str(b), kc_recstr(zn));
            }
        }
        const int64_t s = kc_new("ur3v.test.", 1);
        kc_pri("ur3v.test.", s, 2);
        kc_send_failed(kc_want("ur3v.test.", 10000), false);
        for (int i = 0; i < 2000 && !ku_marked("ur3v.test."); i++) usleep(5000);
        CHECK_MSG(ku_marked("ur3v.test."), "a zone without an SOA is not marked: %s", kc_recstr("ur3v.test."));
        CHECK(kc_scan_over(10000));
        /* the same on the loader's first stream, the answer to a reload of one zone */
        db_reload_result_t rr;
        (void)kc_new("ur4r.test.", 1);
        bool have = ku_reload("ur4r.test.", true, &rr);
        CHECK_MSG(have && !rr.ok && strstr(rr.text, "away") != NULL && !ku_marked("ur4r.test."), "a reload while the database is away: answered %d, ok %d, '%s', %s", have, rr.ok, rr.text, kc_recstr("ur4r.test."));
        have = ku_reload("ur4r.test.", false, &rr);
        CHECK_MSG(have && !rr.ok && ku_marked("ur4r.test."), "a reload of a zone that is refused: answered %d, ok %d, %s (want REJECTED)", have, rr.ok, kc_recstr("ur4r.test."));
    }
    if (kc_case("db-away", "the database is away while many zones change: after a few reads that fail the scan waits and tries one zone at a time, with one line of the log; when the database is back all are asked for at once")) {
        enum { N1 = 10, N2 = 20 };
        char zn[N1 + N2][32];
        int64_t s[N1 + N2];
        log_count("the database of view 'default' cannot be read");
        for (int i = 0; i < N1 + N2; i++) {
            snprintf(zn[i], sizeof(zn[i]), "da%02d.test.", i);
            s[i] = ++g_ksid;
        }
        for (int i = 0; i < N1; i++) kc_pri(zn[i], s[i], 1);
        for (int i = 0; i < N1; i++) kc_send_failed(kc_want(zn[i], 10000), true);
        for (int i = 0; i < 2000 && atomic_load(&g_log_lines) == 0; i++) usleep(5000);
        CHECK_MSG(atomic_load(&g_log_lines) == 1, "%d reads in a row failed: %d line(s) that the database cannot be read (want 1)", N1, atomic_load(&g_log_lines));
        int before = 0, all = 0;
        for (int i = 0; i < N1; i++) before += kc_count(zn[i]);
        const int64_t t1 = mono_ms();
        for (int i = N1; i < N1 + N2; i++) kc_pri(zn[i], s[i], 1);      /* (changes that were read just before it went away) */
        const int64_t end = mono_ms() + 10000;                           /* (a window) */
        while (mono_ms() < end) {
            kc_poll(50);
            ku_fail_open();
        }
        const int may = ku_probes(mono_ms() - t1);
        int asked = 0, marked = 0;
        bool on = false;
        for (int i = N1; i < N1 + N2; i++) asked += kc_count(zn[i]);
        for (int i = 0; i < N1 + N2; i++) all += kc_count(zn[i]);
        all -= before;
        for (int i = 0; i < N1 + N2; i++) marked += ku_marked(zn[i]);
        (void)db_ingest_fill_scan(&on);
        printf("    10 s without the database: %d request(s) for the %d zones that changed then, %d line(s) of the log, %d marked, the scan on %d\n", asked, N2, atomic_load(&g_log_lines), marked, on);
        CHECK_MSG(asked >= 1 && all <= may, "%d request(s) while the database is away, %d of them for the %d zones that changed then (want 1 to %d in all, and one of those: one zone is tried after 1, 2, 4 ... seconds, and the zones that failed before are not asked for at times of their own)",
                  all, asked, N2, may);
        CHECK_MSG(atomic_load(&g_log_lines) == 1 && marked == 0 && on, "%d line(s) of the log (want 1), %d zones marked (want 0), the scan on %d (want 1: an unlogged first fill ends with it)", atomic_load(&g_log_lines), marked, on);
        log_count("the database of view 'default' can be read again");
        int left = N1 + N2;
        const int64_t t0 = mono_ms();
        while (left > 0 && mono_ms() - t0 < 60000) {
            kc_poll(20);
            left = 0;
            for (int i = 0; i < N1 + N2; i++) {
                kc_req_t *r = kc_open(zn[i]);
                if (r) kc_send_pri(r, s[i], 1);
                left += !(kc_rec(zn[i], &z) && z.state == STORE_STATE_STORED);
            }
        }
        printf("    the database is back: every zone stored after %lld ms, %d line(s) of the log\n", (long long)(mono_ms() - t0), atomic_load(&g_log_lines));
        CHECK_MSG(left == 0 && atomic_load(&g_log_lines) == 1, "%d zones are not stored 60 s after the database is back, %d line(s) that it is (want 1)", left, atomic_load(&g_log_lines));
        log_count(NULL);
        CHECK_MSG(kc_scan_over(10000), "the scan did not end");
        for (int i = 0; i < N1 + N2; i++) kc_change(zn[i], s[i], KDB_CH_DELETE, 0, 0, false);      /* (the table of the test's database has few places) */
    }
    if (kc_case("db-one-zone", "a few zones can never be read, and nothing else is asked for: however often that was so, it is not the database; a change of another zone is asked for at once")) {
        enum { N = 3 };
        char zn[N][32];
        int64_t s[N];
        int fails = 0;
        log_count("the database of view 'default' cannot be read");
        for (int i = 0; i < N; i++) {
            snprintf(zn[i], sizeof(zn[i]), "oz%d.test.", i);
            s[i] = ++g_ksid;
            kc_pri(zn[i], s[i], 1);
        }
        const int64_t t0 = mono_ms();
        while (mono_ms() - t0 < 60000 && (fails < 11 || mono_ms() - t0 < 8000)) {      /* (each after 1, 2, 4 ... seconds: 12 in 7 s) */
            kc_poll(50);
            for (int i = 0; i < N; i++) {
                kc_req_t *r = kc_open(zn[i]);
                if (!r) continue;
                kc_send_failed(r, true);
                fails++;
            }
        }
        kc_poll(300);
        printf("    %d reads of %d zones failed in a row in %lld ms: %d line(s) that the database cannot be read\n", fails, N, (long long)(mono_ms() - t0), atomic_load(&g_log_lines));
        CHECK_MSG(fails >= 11, "%d reads failed in 60 s (want 11 or more): the case shows nothing", fails);
        CHECK_MSG(atomic_load(&g_log_lines) == 0, "%d reads of %d zones failed, no other was asked for: %d line(s) that the database cannot be read (want 0)", fails, N, atomic_load(&g_log_lines));
        const int64_t so = g_ksid + 1;
        kc_other("ozo.test.", "three zones that cannot be read");
        for (int i = 0; i < N; i++) {
            kc_req_t *r = kc_want(zn[i], 20000);
            CHECK_MSG(r != NULL, "%s is not asked for any more", zn[i]);
            kc_send_pri(r, s[i], 1);
        }
        for (int i = 0; i < N; i++) CHECK_MSG(kw_stored(zn[i], 1, 20000), "%s can be read again and is not stored: %s", zn[i], kc_recstr(zn[i]));
        log_count(NULL);
        CHECK(kc_scan_over(10000));
        for (int i = 0; i < N; i++) kc_change(zn[i], s[i], KDB_CH_DELETE, 0, 0, false);
        kc_change("ozo.test.", so, KDB_CH_DELETE, 0, 0, false);
    }
    if (kc_case("db-away-probe", "the database is away, and the zone that is tried gets no answer, is deleted or changes while it is tried, or the loader is busy: another zone is tried after it, and the view comes back when one is read")) {
        enum { N = 10, M = 4 };
        char zn[N + M][32];
        int64_t s[N + M];
        int n0[N + M], t[5] = { -1, -1, -1, -1, -1 };
        bool gone[N + M] = { false };
        const int64_t was = g_ing_fetch_timeout_ms;
        log_count("the database of view 'default' cannot be read");
        for (int i = 0; i < N + M; i++) {
            snprintf(zn[i], sizeof(zn[i]), "dp%02d.test.", i);
            s[i] = ++g_ksid;
        }
        for (int i = 0; i < N; i++) kc_pri(zn[i], s[i], 1);
        for (int i = 0; i < N; i++) kc_send_failed(kc_want(zn[i], 10000), true);
        for (int i = 0; i < 2000 && atomic_load(&g_log_lines) == 0; i++) usleep(5000);
        CHECK_MSG(atomic_load(&g_log_lines) == 1, "%d reads in a row failed: %d line(s) that the database cannot be read (want 1)", N, atomic_load(&g_log_lines));
        kc_change(zn[0], s[0], KDB_CH_DELETE, 0, 0, false);              /* (one that waits in the list) */
        gone[0] = true;
        g_ing_fetch_timeout_ms = 3000;
        for (int i = 0; i < N + M; i++) n0[i] = kc_count(zn[i]);
        const int d0 = n0[0];
        for (int i = N; i < N + M; i++) kc_pri(zn[i], s[i], 1);          /* (zones for the scan) */
        const int64_t t0 = mono_ms();
        t[0] = ku_next(zn, N + M, n0, 20000);                            /* no answer */
        CHECK_MSG(t[0] >= 0, "no zone was tried in 20 s");
        t[1] = ku_next(zn, N + M, n0, 30000);                            /* deleted, and no answer */
        const int64_t t1 = mono_ms();
        printf("    %s was tried and got no answer; the next one that was tried, after %lld ms: %s\n", t[0] < 0 ? "none" : zn[t[0]], (long long)(t1 - t0), t[1] < 0 ? "none" : zn[t[1]]);
        CHECK_MSG(t[1] >= 0 && t[1] != t[0], "the zone that got no answer (%s) is tried again and no other is (then %s): the view stays away for as long as that zone cannot be read", t[0] < 0 ? "none" : zn[t[0]], t[1] < 0 ? "none" : zn[t[1]]);
        if (t[1] >= 0) {
            kc_change(zn[t[1]], s[t[1]], KDB_CH_DELETE, 0, 0, false);
            gone[t[1]] = true;
            t[2] = ku_next(zn, N + M, n0, 40000);                        /* changed, and its read fails */
            CHECK_MSG(t[2] >= 0 && t[2] != t[1], "%s was deleted while it was tried: no other zone was tried in 40 s (%s)", zn[t[1]], t[2] < 0 ? "none" : zn[t[2]]);
        }
        if (t[2] >= 0) {
            kc_pri(zn[t[2]], s[t[2]], 2);
            kc_send_failed(kc_open(zn[t[2]]), true);
            t[3] = ku_next(zn, N + M, n0, 40000);
            CHECK_MSG(t[3] >= 0, "%s changed while it was tried: no zone was tried in 40 s", zn[t[2]]);
        }
        if (t[3] >= 0) {
            kc_send_busy(kc_open(zn[t[3]]), s[t[3]]);                    /* busy */
            t[4] = ku_next(zn, N + M, n0, 40000);
            CHECK_MSG(t[4] >= 0 && t[4] != t[3], "the loader was busy for %s: the next zone that was tried in 40 s is %s (want another one)", zn[t[3]], t[4] < 0 ? "none" : zn[t[4]]);
        }
        printf("    tried: %s, %s (deleted), %s (changed), %s (busy), %s in %lld ms\n", t[0] < 0 ? "none" : zn[t[0]], t[1] < 0 ? "none" : zn[t[1]], t[2] < 0 ? "none" : zn[t[2]], t[3] < 0 ? "none" : zn[t[3]],
               t[4] < 0 ? "none" : zn[t[4]], (long long)(mono_ms() - t0));
        CHECK_MSG(atomic_load(&g_log_lines) == 1, "%d line(s) that the database cannot be read (want 1)", atomic_load(&g_log_lines));
        g_ing_fetch_timeout_ms = was;
        log_count("the database of view 'default' can be read again");
        int left = N + M;
        for (const int64_t t2 = mono_ms(); left > 0 && mono_ms() - t2 < 60000;) {      /* the database is back */
            kc_poll(20);
            left = 0;
            for (int i = 0; i < N + M; i++) {
                if (gone[i]) continue;
                kc_req_t *r = kc_open(zn[i]);
                if (r) kc_send_pri(r, s[i], 1);
                left += !(kc_rec(zn[i], &z) && z.state == STORE_STATE_STORED);
            }
        }
        CHECK_MSG(left == 0 && atomic_load(&g_log_lines) == 1, "%d zones are not stored 60 s after the database is back, %d line(s) that it is (want 1)", left, atomic_load(&g_log_lines));
        CHECK_MSG(kc_count(zn[0]) == d0, "%s was deleted and was asked for %d more time(s)", zn[0], kc_count(zn[0]) - d0);
        log_count(NULL);
        CHECK_MSG(kc_scan_over(10000), "the scan did not end");
        for (int i = 0; i < N + M; i++)
            if (!gone[i]) kc_change(zn[i], s[i], KDB_CH_DELETE, 0, 0, false);
    }
    if (kc_case("slow-body", "a body takes longer than the time a loader may be silent: it is taken when it comes, and is not asked for a second time, when it begins late and when it comes slowly")) {
        const int64_t was = g_ing_fetch_timeout_ms;
        for (int i = 0; i < 2; i++) {
            const char *zn = i ? "sb2.test." : "sb1.test.";
            const int64_t s = kc_new(zn, 1);
            CHECK(kc_scan_over(10000));
            g_ing_fetch_timeout_ms = 1000;                               /* (4 seconds while the loader says something) */
            kc_pri(zn, s, 2);
            kc_req_t *r = kc_want(zn, 10000);
            CHECK_MSG(r != NULL, "%s: not asked for", zn);
            if (!r) break;
            const int n = kc_count(zn);
            const int64_t t0 = mono_ms();
            if (i == 0) {
                while (mono_ms() - t0 < 6000) kc_poll(50);               /* (a window: the loader reads) */
                db_reload_result_t rr;                                   /* (an operator who asks for the zone is told now, not when the body is here: the loader does nothing else for a reload until it has its answer) */
                (void)kc_reload_kind(zn, s, 2, KDB_ZK_PRIMARY);
                const bool have = kc_reload_result(&rr);
                CHECK_MSG(have && !rr.ok && strstr(rr.text, "still") != NULL, "a reload of %s while its body is late: answered %d, ok %d, '%s'", zn, have, rr.ok, rr.text);
                r = kc_open(zn);                                         /* (the first request: no other came) */
                kc_send_pri(r, s, 2);
            } else {
                r->done = true;
                zone_image_t *img = zone_img(zn, 2);
                zi_zone_msgs(&g_ke, 0, zn, s, 2, img, r->id, NULL, NULL, 0, 2);
                zone_image_free(img);
                CHECK(!g_ke.err);
                const size_t len = g_ke.len, part = len / 14 + 1;
                for (size_t off = 0; off < len; off += part) {
                    CHECK(write(g_kf[0], g_ke.buf + off, len - off < part ? len - off : part) > 0);
                    const int64_t tp = mono_ms();
                    while (mono_ms() - tp < 500) kc_poll(50);
                }
                kdb_enc_reset(&g_ke);
            }
            const int64_t t1 = mono_ms() - t0;
            const bool st = kw_stored(zn, 2, 5000);
            printf("    %s: the body came %s %lld ms: stored %d, asked for again %d time(s)\n", zn, i ? "slowly, in" : "after", (long long)t1, st, kc_count(zn) - n);
            CHECK_MSG(st && kc_count(zn) == n, "%s: the body came %s %lld ms: stored %d (want 1), asked for again %d time(s) (want 0): a zone that takes so long is never installed, %s", zn, i ? "slowly, in" : "after",
                      (long long)t1, st, kc_count(zn) - n, kc_recstr(zn));
            g_ing_fetch_timeout_ms = was;
            if (!st) {                                                   /* (for the cases that follow) */
                kc_send_pri(kc_want(zn, 20000), s, 2);
                (void)kw_stored(zn, 2, 10000);
            }
        }
        g_ing_fetch_timeout_ms = was;
    }
    if (kc_case("late-changed", "the zone changes while its body is late: the newer version is asked for, not waited for, and the old body that comes after it is not taken")) {
        const int64_t s = kc_new("lc.test.", 1), was = g_ing_fetch_timeout_ms;
        CHECK(kc_scan_over(10000));
        db_reload_result_t rr;
        g_ing_fetch_timeout_ms = 1000;
        kc_pri("lc.test.", s, 2);
        kc_req_t *const r1 = kc_want("lc.test.", 10000);
        CHECK(r1 != NULL);
        const int64_t t0 = mono_ms();
        while (mono_ms() - t0 < 2500) kc_poll(50);                       /* (late after one second; nothing that can be read says so) */
        (void)kc_reload_kind("lc.test.", s, 2, KDB_ZK_PRIMARY);
        const bool late = kc_reload_result(&rr) && strstr(rr.text, "still") != NULL;
        CHECK_MSG(late, "the body of lc.test. is not late ('%s'): the case shows nothing", rr.text);
        g_ing_fetch_timeout_ms = was;
        const int n = kc_count("lc.test.");
        (void)kc_reload_kind("lc.test.", s, 3, KDB_ZK_PRIMARY);
        for (const int64_t t = mono_ms(); mono_ms() - t < 10000 && kc_count("lc.test.") == n;) kc_poll(20);
        CHECK_MSG(kc_count("lc.test.") == n + 1, "the zone changed while its body was late, and a reload: the newer version was asked for %d time(s) in 10 s (want 1)", kc_count("lc.test.") - n);
        kc_req_t *const r2 = kc_open("lc.test.");
        if (r1 && r2 && r2 != r1) {
            kc_send_pri(r2, s, 3);
            const bool have = kc_reload_result(&rr);
            CHECK_MSG(have && rr.ok, "the reload: answered %d, ok %d, '%s'", have, rr.ok, rr.text);
            CHECK_MSG(kw_stored("lc.test.", 3, 10000), "%s", kc_recstr("lc.test."));
        } else {
            (void)kc_reload_result(&rr);
            CHECK_MSG(false, "the reload was answered '%s'", rr.text);
        }
        kc_send_pri(r1, s, 2);                                           /* (the old body, at last) */
        for (const int64_t t = mono_ms(); mono_ms() - t < 1500;) kc_poll(50);      /* (a window) */
        CHECK_MSG(kw_stored("lc.test.", 3, 5000) && kc_count("lc.test.") == n + 1, "the old body came last: %s, asked for %d more time(s) (want 0)", kc_recstr("lc.test."), kc_count("lc.test.") - n - 1);
        CHECK(kc_scan_over(10000));
        kc_change("lc.test.", s, KDB_CH_DELETE, 0, 0, false);
    }
    if (kc_case("late-changes", "the zone changes again and again, faster than its bodies come: never more than two are asked for at a time, and the newest version is the one that is stored")) {
        const int64_t s = kc_new("lm.test.", 1), was = g_ing_fetch_timeout_ms;
        CHECK(kc_scan_over(10000));
        const int n0 = kc_count("lm.test.");
        g_ing_fetch_timeout_ms = 1500;
        int out = 0;
        for (int i = 0; i < 5; i++) {
            kc_pri("lm.test.", s, (uint64_t)(2 + i));
            for (const int64_t t = mono_ms(); mono_ms() - t < 1900;) kc_poll(50);
            out = kc_count("lm.test.") - n0;
            if (i == 1) CHECK_MSG(out == 2, "the second change, the body of the first is late: %d request(s) (want 2)", out);
        }
        CHECK_MSG(out == 2, "5 changes while the bodies are late: %d requests are out (want 2)", out);
        g_ing_fetch_timeout_ms = was;
        int most = 0, answered = 0;
        bool st = false;
        for (const int64_t t = mono_ms(); !st && mono_ms() - t < 60000;) {
            kc_poll(50);
            out = 0;
            int first = -1;
            for (int i = 0; i < g_nkr; i++)
                if (!g_kr[i].done && strcmp(g_kr[i].name, "lm.test.") == 0) {
                    out++;
                    if (first < 0) first = i;
                }
            if (out > most) most = out;
            if (first >= 0) {                                            /* (the oldest first: the first two are versions 2 and 3, what is asked for after that is the newest) */
                kc_send_pri(&g_kr[first], s, answered < 2 ? (uint32_t)(2 + answered) : 6);
                answered++;
            }
            st = kw_stored("lm.test.", 6, 200);
        }
        CHECK_MSG(st && most <= 2, "the bodies came: the newest version stored %d, at most %d request(s) out (want 2), %d answered, %s", st, most, answered, kc_recstr("lm.test."));
        CHECK(kc_scan_over(10000));
        kc_change("lm.test.", s, KDB_CH_DELETE, 0, 0, false);
    }
    if (kc_case("late-failed", "a query's request and the fill's are late, the zone changes, and both fail: the newer version is asked for, and the query waits for that one and is not told that it failed")) {
        const int64_t s = ++g_ksid, was = g_ing_fetch_timeout_ms;
        CHECK(kc_scan_over(10000));
        kc_pri("lf.test.", s, 1);
        kc_req_t *const r1 = kc_want("lf.test.", 10000);                 /* (the fill's) */
        CHECK(r1 != NULL && park_fetch_request(0, "default", "lf.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
        for (const int64_t t = mono_ms(); mono_ms() - t < 10000 && kc_count("lf.test.") < 2;) kc_poll(20);
        kc_req_t *const r2 = kc_open("lf.test.");
        CHECK_MSG(r2 != NULL && r2 != r1, "the query's own request was not made: the case shows nothing");
        g_ing_fetch_timeout_ms = 1000;
        for (const int64_t t = mono_ms(); mono_ms() - t < 2500;) kc_poll(50);      /* (late) */
        g_ing_fetch_timeout_ms = was;
        kc_pri("lf.test.", s, 2);
        for (const int64_t t = mono_ms(); mono_ms() - t < 1000;) kc_poll(50);      /* (a window) */
        CHECK_MSG(kc_count("lf.test.") == 2, "two requests are out, and %d more were made", kc_count("lf.test.") - 2);
        drain_wakes();
        kc_send_failed(r1, false);                                       /* (refused, as the version of then) */
        for (const int64_t t = mono_ms(); mono_ms() - t < 10000 && kc_count("lf.test.") < 3;) kc_poll(20);
        kc_req_t *const r3 = kc_open("lf.test.");
        CHECK_MSG(kc_count("lf.test.") == 3, "one of two requests for an older version was refused: the newer one is not asked for in 10 s, %s", kc_recstr("lf.test."));
        park_key_t k;
        memset(&k, 0, sizeof(k));
        kc_send_failed(r2, false);
        const bool told = wake_for("lf.test.", &k, 1500);                /* (a window) */
        CHECK_MSG(!told, "the late request of the query failed while the newer version is on its way: the query is woken, failed %d", k.failed);
        if (r3 && r3 != r1 && r3 != r2) {
            kc_send_pri(r3, s, 2);
            CHECK_MSG(wake_for("lf.test.", &k, 10000) && !k.failed && kw_stored("lf.test.", 2, 10000), "the newer version came: %s", kc_recstr("lf.test."));
        }
        CHECK(kc_scan_over(10000));
        kc_change("lf.test.", s, KDB_CH_DELETE, 0, 0, false);
    }
    if (kc_case("slow-stream", "a body comes slowly, for longer than a database may be silent, and others wait behind it: its database is not away")) {
        enum { N = 10 };
        char zn[N][32];
        int64_t s[N];
        const int64_t was = g_ing_fetch_timeout_ms;
        CHECK(kc_scan_over(10000));
        for (int i = 0; i < N; i++) {
            snprintf(zn[i], sizeof(zn[i]), "sw%02d.test.", i);
            s[i] = ++g_ksid;
            kc_pri(zn[i], s[i], 1);
        }
        for (int i = 0; i < N; i++) CHECK_MSG(kc_want(zn[i], 10000) != NULL, "%s was not asked for", zn[i]);
        log_count("the database of view 'default' cannot be read");
        kc_req_t *const r = kc_open(zn[0]);
        int lines = -1;
        if (r) {
            r->done = true;
            zone_image_t *img = zone_img(zn[0], 1);
            zi_zone_msgs(&g_ke, 0, zn[0], s[0], 1, img, r->id, NULL, NULL, 0, 1);
            zone_image_free(img);
            CHECK(!g_ke.err);
            const size_t len = g_ke.len, part = (len - len / 2) / 18 + 1;
            g_ing_fetch_timeout_ms = 2000;
            for (size_t off = 0; off < len;) {                           /* (the first half at once: its ZONE_BEGIN is in it) */
                const size_t n = off == 0 ? len / 2 : len - off < part ? len - off : part;
                CHECK(write(g_kf[0], g_ke.buf + off, n) > 0);
                off += n;
                for (const int64_t tp = mono_ms(); off < len && mono_ms() - tp < 700;) kc_poll(50);
            }
            kdb_enc_reset(&g_ke);
            lines = atomic_load(&g_log_lines);
        }
        CHECK_MSG(lines == 0, "a body came in 12 s (8 s are a silence), %d others wait: %d line(s) that the database cannot be read (want 0)", N - 1, lines);
        int left = N;
        for (const int64_t t1 = mono_ms(); left > 0 && mono_ms() - t1 < 60000;) {
            kc_poll(20);
            left = 0;
            for (int i = 0; i < N; i++) {
                kc_req_t *q = kc_open(zn[i]);
                if (q) kc_send_pri(q, s[i], 1);
                left += !(kc_rec(zn[i], &z) && z.state == STORE_STATE_STORED);
            }
        }
        g_ing_fetch_timeout_ms = was;
        CHECK_MSG(left == 0, "the answers came: %d zones are not stored", left);
        log_count(NULL);
        CHECK_MSG(kc_scan_over(10000), "the scan did not end");
        for (int i = 0; i < N; i++) kc_change(zn[i], s[i], KDB_CH_DELETE, 0, 0, false);
    }
    if (kc_case("slow-one", "one zone takes twice as long as a request may wait, and the loader reads nothing else meanwhile: its database is not away")) {
        enum { N = 12 };
        char zn[N][32];
        int64_t s[N];
        const int64_t was = g_ing_fetch_timeout_ms;
        CHECK(kc_scan_over(10000));
        g_ing_fetch_timeout_ms = 3000;                                   /* (a silence is four times that: the window ends well before it, whatever the machine does) */
        log_count("the database of view 'default' cannot be read");
        const int64_t t0 = mono_ms();
        for (int i = 0; i < N; i++) {
            snprintf(zn[i], sizeof(zn[i]), "so%02d.test.", i);
            s[i] = ++g_ksid;
            kc_pri(zn[i], s[i], 1);
        }
        for (int i = 0; i < N; i++) CHECK_MSG(kc_want(zn[i], 10000) != NULL, "%s was not asked for", zn[i]);
        while (mono_ms() - t0 < 6500) kc_poll(50);      /* (a window: the loader reads the first one) */
        const int lines = atomic_load(&g_log_lines);
        int again = -N;
        for (int i = 0; i < N; i++) again += kc_count(zn[i]);
        CHECK_MSG(lines == 0 && again == 0, "%d requests wait behind one that takes 6 s (3 s are late): %d line(s) that the database cannot be read (want 0), %d request(s) made again (want 0)", N - 1, lines, again);
        int left = N;
        for (const int64_t t1 = mono_ms(); left > 0 && mono_ms() - t1 < 60000;) {
            kc_poll(20);
            left = 0;
            for (int i = 0; i < N; i++) {
                kc_req_t *r = kc_open(zn[i]);
                if (r) kc_send_pri(r, s[i], 1);
                left += !(kc_rec(zn[i], &z) && z.state == STORE_STATE_STORED);
            }
        }
        g_ing_fetch_timeout_ms = was;
        CHECK_MSG(left == 0, "the answers came: %d zones are not stored", left);
        log_count(NULL);
        CHECK_MSG(kc_scan_over(10000), "the scan did not end");
        for (int i = 0; i < N; i++) kc_change(zn[i], s[i], KDB_CH_DELETE, 0, 0, false);
    }
    if (kc_case("db-silent", "a database that gives no answer at all is away like one that says so; a loader that is slow and answers is not")) {
        enum { N = 10 };
        const int64_t was = g_ing_fetch_timeout_ms;
        for (int slow = 1; slow >= 0; slow--) {
            char zn[N][32];
            int64_t s[N];
            const int64_t so = kc_new(slow ? "sla.test." : "slb.test.", 1);
            const int64_t so_at = mono_ms();
            const char *const other = slow ? "sla.test." : "slb.test.";
            CHECK(kc_scan_over(10000));
            log_count("the database of view 'default' cannot be read");
            const int64_t ts = mono_ms();                                /* (no request is older) */
            for (int i = 0; i < N; i++) {
                snprintf(zn[i], sizeof(zn[i]), "sl%d%02d.test.", slow, i);
                s[i] = ++g_ksid;
                kc_pri(zn[i], s[i], 1);
            }
            for (int i = 0; i < N; i++) CHECK_MSG(kc_want(zn[i], 10000) != NULL, "%s was not asked for", zn[i]);
            g_ing_fetch_timeout_ms = 2000;
            const int64_t t0 = mono_ms();
            int answers = 0, lines = 0;
            int64_t silence = 0, last = so_at;
            while (mono_ms() - t0 < (slow ? 46000 : 14000)) {            /* (slow: a window, longer than the 20 times of a request after which a view is away for a silence of its own: the N requests are out all the time) */
                if (slow) {
                    kc_pri(other, so, (uint64_t)(2 + answers));
                    kc_req_t *r = kc_want(other, 1500);
                    kc_send_pri(r, so, (uint32_t)(2 + answers));
                    const int64_t now = mono_ms();
                    if (now - last > silence) silence = now - last;
                    if (r) last = now;
                    answers += r != NULL;
                }
                kc_poll(300);
                lines = atomic_load(&g_log_lines);
                if (!slow && lines > 0) break;
            }
            const int64_t t2 = mono_ms();
            printf("    %s: %d line(s) that the database cannot be read after %lld ms, %d other request(s) answered, the longest time without one %lld ms\n", slow ? "a slow loader" : "no answer at all", lines,
                   (long long)(mono_ms() - t0), answers, (long long)silence);
            if (slow) CHECK_MSG(lines == 0 && answers > 5, "a slow loader that answers (%d times, the longest time without %lld ms, 8000 ms are silence): %d line(s) that the database cannot be read (want 0)", answers, (long long)silence, lines);
            else CHECK_MSG(lines == 1, "%d requests had no answer, and no other either: %d line(s) that the database cannot be read in 14 s (want 1)", N, lines);
            if (!slow && lines == 1) CHECK_MSG(t2 - ts >= 7900 && t2 - t0 <= 10800, "the database was taken for away %lld ms after the first request and %lld ms after the last (want 8 s: four times the time of a request)", (long long)(t2 - ts), (long long)(t2 - t0));
            g_ing_fetch_timeout_ms = was;
            log_count("the database of view 'default' can be read again");
            int left = N;
            for (const int64_t t1 = mono_ms(); left > 0 && mono_ms() - t1 < 60000;) {
                kc_poll(20);
                left = 0;
                for (int i = 0; i < N; i++) {
                    kc_req_t *r = kc_open(zn[i]);
                    if (r) kc_send_pri(r, s[i], 1);
                    left += !(kc_rec(zn[i], &z) && z.state == STORE_STATE_STORED);
                }
            }
            CHECK_MSG(left == 0 && atomic_load(&g_log_lines) == (slow ? 0 : 1), "the answers came: %d zones are not stored, %d line(s) that the database can be read again (want %d)", left, atomic_load(&g_log_lines), slow ? 0 : 1);
            log_count(NULL);
            CHECK_MSG(kc_scan_over(10000), "the scan did not end");
            for (int i = 0; i < N; i++) kc_change(zn[i], s[i], KDB_CH_DELETE, 0, 0, false);
        }
    }
    if (kc_case("limit-late", "a limit was raised, and the loader still has the old one when the zone is asked for again: it is asked for once more when the loader has the new configuration")) {
        static server_config_t lcfg;
        const int64_t s = kc_new("ll.test.", 1);
        lcfg = g_kcfg;
        lcfg.generation += 100;
        kc_pri("ll.test.", s, 2);
        kc_req_t *r = kc_want("ll.test.", 10000);
        for (int i = 0; i < 2; i++) {                                    /* the old configuration; the new one, which the loader has not read yet */
            if (i) {
                atomic_store_explicit(&g_config_db.active, &lcfg, memory_order_release);
                db_ingest_config_changed();
                r = kc_want("ll.test.", 10000);
                CHECK_MSG(r != NULL, "not asked for after a new configuration");
            }
            if (!r) break;
            kc_send_limit(r);
            for (int k = 0; k < 2000 && !ku_marked("ll.test."); k++) usleep(5000);
            CHECK(ku_marked("ll.test.") && kc_scan_over(10000));
        }
        const int n = kc_count("ll.test.");
        kc_poll(3000);                                                   /* (a window: it is not asked for at times of its own) */
        CHECK_MSG(kc_count("ll.test.") == n, "a version over the limit was asked for %d more time(s) with nothing new", kc_count("ll.test.") - n);
        kdb_msg_t m;
        kdb_enc_begin(&g_ke, KDB_T_BATCH_BEGIN);                         /* (a loader that takes a new configuration compares its sources and sends a batch, an empty one too) */
        kdb_enc_u64(&g_ke, 1, g_kbid); kdb_enc_u8(&g_ke, 2, KDB_BATCH_DIFF); kdb_enc_u64(&g_ke, 3, 0); kdb_enc_u64(&g_ke, 5, lcfg.generation);
        kdb_enc_end(&g_ke);
        ch_send(g_ka[0], &g_ke);
        p_batch_end(g_ka[0], &g_ke, g_kbid++, 0, 0);
        CHECK(p_result(&g_kmain, &m, STORE_IO_WAIT_MS));
        r = kc_want("ll.test.", 10000);
        CHECK_MSG(r != NULL, "the loader has the new configuration, and the zone that it refused for the old limit is not asked for in 10 s: %s", kc_recstr("ll.test."));
        kc_send_pri(r, s, 2);
        CHECK_MSG(!r || kw_stored("ll.test.", 2, 10000), "%s", kc_recstr("ll.test."));
        /* a read that began with the old configuration ends when the loader has the new one */
        static server_config_t lcfg2;
        lcfg2 = lcfg;
        lcfg2.generation++;
        atomic_store_explicit(&g_config_db.active, &lcfg2, memory_order_release);
        db_ingest_config_changed();
        kc_pri("ll.test.", s, 3);
        r = kc_want("ll.test.", 10000);
        CHECK(r != NULL);
        kdb_enc_begin(&g_ke, KDB_T_BATCH_BEGIN);
        kdb_enc_u64(&g_ke, 1, g_kbid); kdb_enc_u8(&g_ke, 2, KDB_BATCH_DIFF); kdb_enc_u64(&g_ke, 3, 0); kdb_enc_u64(&g_ke, 5, lcfg2.generation);
        kdb_enc_end(&g_ke);
        ch_send(g_ka[0], &g_ke);
        p_batch_end(g_ka[0], &g_ke, g_kbid++, 0, 0);
        CHECK(p_result(&g_kmain, &m, STORE_IO_WAIT_MS));
        kc_send_limit(r);
        r = kc_want("ll.test.", 10000);
        CHECK_MSG(r != NULL, "refused for the old limit by a read that began before the loader had the new configuration: not asked for again in 10 s: %s", kc_recstr("ll.test."));
        kc_send_pri(r, s, 3);
        CHECK_MSG(!r || kw_stored("ll.test.", 3, 10000), "%s", kc_recstr("ll.test."));
        atomic_store_explicit(&g_config_db.active, &g_kcfg, memory_order_release);
        db_ingest_config_changed();
        CHECK(kc_scan_over(10000));
    }
    if (kc_case("db-away-list", "the database goes away when every wanted zone is on its way and the scan has ended: one zone at a time is tried, no zone is forgotten, not at a change of the configuration either")) {
        enum { N = 10 };
        char zn[N + 1][32];
        int64_t s[N + 1];
        for (int i = 0; i <= N; i++) {
            snprintf(zn[i], sizeof(zn[i]), "dl%02d.test.", i);
            s[i] = ++g_ksid;
        }
        for (int i = 0; i < N; i++) kc_pri(zn[i], s[i], 1);
        for (int i = 0; i < N; i++) CHECK_MSG(kc_want(zn[i], 10000) != NULL, "%s was not asked for", zn[i]);
        CHECK_MSG(kc_scan_over(10000), "the scan did not end with %d zones on their way: the case shows nothing", N);
        log_count("the database of view 'default' cannot be read");
        for (int i = 0; i < N; i++) kc_send_failed(kc_open(zn[i]), true);
        for (int i = 0; i < 2000 && atomic_load(&g_log_lines) == 0; i++) usleep(5000);
        CHECK_MSG(atomic_load(&g_log_lines) == 1, "%d reads in a row failed: %d line(s) that the database cannot be read (want 1)", N, atomic_load(&g_log_lines));
        int before = 0, all = 0;
        for (int i = 0; i < N; i++) before += kc_count(zn[i]);
        int64_t t0 = mono_ms();
        while (mono_ms() - t0 < 8000) {                                  /* (a window) */
            kc_poll(50);
            ku_fail_open();
        }
        int may = ku_probes(mono_ms() - t0);
        for (int i = 0; i < N; i++) all += kc_count(zn[i]);
        all -= before;
        printf("    8 s without the database, the scan is off: %d request(s) for the %d zones (at most %d)\n", all, N, may);
        CHECK_MSG(all >= 1 && all <= may, "the scan is off: %d request(s) for %d zones while the database is away (want 1 to %d: one is tried after 1, 2, 4 ... seconds)", all, N, may);
        /* the scan is on and finds one zone more: the probes are not only its own */
        kc_pri(zn[N], s[N], 1);
        before = 0;
        for (int i = 0; i < N; i++) before += kc_count(zn[i]);
        all = 0;
        for (t0 = mono_ms(); mono_ms() - t0 < 60000 && (all < 1 || kc_count(zn[N]) < 1);) {
            kc_poll(50);
            ku_fail_open();
            all = -before;
            for (int i = 0; i < N; i++) all += kc_count(zn[i]);
        }
        printf("    one zone more: after %lld ms it was asked for %d time(s), the others %d time(s)\n", (long long)(mono_ms() - t0), kc_count(zn[N]), all);
        CHECK_MSG(all >= 1 && kc_count(zn[N]) >= 1, "60 s with a zone that the scan finds: it was asked for %d time(s), the %d that failed before %d time(s) (want both tried)", kc_count(zn[N]), N, all);
        /* the configuration changes: every zone is asked for once more */
        db_ingest_config_changed();
        int open = 0;
        for (t0 = mono_ms(); mono_ms() - t0 < 20000 && open <= N;) {
            kc_poll(20);
            open = 0;
            for (int i = 0; i <= N; i++) open += kc_open(zn[i]) != NULL;
        }
        CHECK_MSG(open == N + 1, "20 s after a change of the configuration %d of %d zones are asked for", open, N + 1);
        for (int i = 0; i <= N; i++) kc_send_failed(kc_open(zn[i]), true);
        /* the database is back: the next zone that is tried is read, and the others are asked for at once */
        int left = N + 1;
        int64_t first = 0;
        for (t0 = mono_ms(); left > 0 && mono_ms() - t0 < 60000 && (first == 0 || mono_ms() - first < 20000);) {
            kc_poll(20);
            left = 0;
            for (int i = 0; i <= N; i++) {
                kc_req_t *r = kc_open(zn[i]);
                if (r) {
                    if (first == 0) {
                        kc_poll(1000);                                   /* (its answer takes a while: the others wait for it meanwhile) */
                        first = mono_ms();
                        r = kc_open(zn[i]);
                    }
                    kc_send_pri(r, s[i], 1);
                }
                left += !(kc_rec(zn[i], &z) && z.state == STORE_STATE_STORED);
            }
        }
        printf("    the database is back: every zone stored %lld ms after the first was read\n", (long long)(mono_ms() - first));
        CHECK_MSG(left == 0, "%d zones are not stored %lld ms after the first one was read", left, (long long)(first ? mono_ms() - first : -1));
        log_count(NULL);
        CHECK_MSG(kc_scan_over(10000), "the scan did not end");
        for (int i = 0; i <= N; i++) kc_change(zn[i], s[i], KDB_CH_DELETE, 0, 0, false);
    }
}

static void kc_cases(void) {
    store_zone_t z;
    if (kc_case("copy-looks", "the first version of a primary is stored: a copy of an earlier life as a secondary is looked for only when the store has a copy of a zone at all (the first case: it has none)")) {
        char zn[64];
        xfr_store_wait_start(20000);                                     /* (until the restore thread has gone through the store once, a copy is looked for) */
        const uint64_t n0 = atomic_load(&xfr_store_test_stored_looks);
        (void)kc_new("cl0.test.", 1);
        (void)kc_new("cl1.test.", 1);                                    /* (the look comes after the write that kc_new() waits for) */
        const uint64_t n1 = atomic_load(&xfr_store_test_stored_looks);
        CHECK_MSG(n0 == n1, "a store without any copy is looked at for one at every new primary: %" PRIu64 " looks", n1);
        const int64_t s = kc_new("clsec.test.", 1);
        CHECK_MSG(atomic_load(&xfr_store_test_stored_looks) == n1, "looked for a copy again in a store without any");
        CHECK(kc_become("clsec.test.", s));
        kc_transfer("clsec.test.", 3);                                   /* (its copy is in the store) */
        (void)kc_new("cllast.test.", 1);
        for (int i = 0; i < 1000 && atomic_load(&xfr_store_test_stored_looks) == n1; i++) usleep(10000);
        CHECK_MSG(atomic_load(&xfr_store_test_stored_looks) == n1 + 1, "the store has a copy: %" PRIu64 " look(s) for the next primary (want 1)", atomic_load(&xfr_store_test_stored_looks) - n1);
        for (int i = 0; i < g_nkz;) {                                    /* (the table of the test's database has few places) */
            if (strncmp(g_kz[i].name, "cl", 2) != 0) { i++; continue; }
            snprintf(zn, sizeof(zn), "%s", g_kz[i].name);
            kc_change(zn, g_kz[i].sid, KDB_CH_DELETE, 0, 0, false);
        }
    }
    if (kc_case("cold", "a zone out of memory, and one below another zone of the server, become secondaries; a pass goes by before the new settings come")) {
        (void)kc_new("kp.test.", 1);
        CHECK(attach_mem("kp.test.", 5000));                             /* (in memory: a name below it that is no zone gets its NXDOMAIN) */
        const int64_t s1 = kc_new("cold1.test.", 1), s2 = kc_new("kid.kp.test.", 1);
        kc_rd_t rd;
        kc_rd_start(&rd, "cold1.test.", "kid.kp.test.");
        kc_sec("cold1.test.", s1, 2);
        kc_sec("kid.kp.test.", s2, 2);
        CHECK(kc_want("cold1.test.", 10000) && kc_want("kid.kp.test.", 10000));
        const bool r1 = kc_rec("cold1.test.", &z);
        CHECK_MSG(r1 && z.state == STORE_STATE_STORED && !(z.flags & STORE_F_NONSTORE) && (z.flags & STORE_F_STALE) && z.stamp_gen == 2, "the change is recorded, the settings are not here: %s",
                  kc_recstr("cold1.test."));
        kc_pass();
        const int a1 = kc_ask_cold("cold1.test."), a2 = kc_ask_cold("kid.kp.test.");
        printf("    before the settings: cold1 %s, kid.kp %s\n", kc_str(a1), kc_str(a2));
        CHECK_MSG(a1 == 81, "a zone out of memory, after the change and a pass: %s (want 192.0.2.81), %s", kc_str(a1), kc_recstr("cold1.test."));
        CHECK_MSG(a2 == 81, "the same below a zone of the server: %s (want 192.0.2.81), %s", kc_str(a2), kc_recstr("kid.kp.test."));
        if (in_memory("cold1.test.")) CHECK(evict_zone("cold1.test."));    /* (out of memory when the settings come) */
        if (in_memory("kid.kp.test.")) CHECK(evict_zone("kid.kp.test."));
        const bool f1 = kc_finish("cold1.test.", s1, 20000), f2 = kc_finish("kid.kp.test.", s2, 20000);
        const int b1 = kc_ask_after("cold1.test.", 10000), b2 = kc_ask_after("kid.kp.test.", 10000);
        printf("    secondaries, no transfer yet: cold1 %s, kid.kp %s\n", kc_str(b1), kc_str(b2));
        CHECK_MSG(f1 && b1 == 81, "a secondary with no transfer yet: done %d, %s (want 192.0.2.81), %s", f1, kc_str(b1), kc_recstr("cold1.test."));
        CHECK_MSG(f2 && b2 == 81, "the same below a zone of the server: done %d, %s (want 192.0.2.81), %s", f2, kc_str(b2), kc_recstr("kid.kp.test."));
        kc_rd_stop(&rd);
        printf("    the queries all the time: %llu answered, %llu not answered (out of memory), %llu wrong\n", (unsigned long long)atomic_load(&rd.ok), (unsigned long long)atomic_load(&rd.dropped),
               (unsigned long long)atomic_load(&rd.bad));
        CHECK_MSG(atomic_load(&rd.bad) == 0, "%llu answers that are no data during the change, the first: %s", (unsigned long long)atomic_load(&rd.bad), kc_str(atomic_load(&rd.first_bad)));
        zone_db_entry_t *e = dbreg_pin_entry("default", "cold1.test.");
        const zone_x_t *x = e ? zone_x(e) : NULL;
        CHECK_MSG(e && e->is_secondary && atomic_load(&e->serial) == 1 && atomic_load(&e->refresh_now) && !atomic_load(&e->is_transferring) && x && atomic_load(&x->xfr_take_any_serial) &&
                  atomic_load(&x->xfr_axfr_once),
                  "the secondary: serial %u, refresh now %d, a transfer held %d, any serial %d, AXFR once %d", e ? (unsigned)atomic_load(&e->serial) : 0u, e && atomic_load(&e->refresh_now),
                  e && atomic_load(&e->is_transferring), x && atomic_load(&x->xfr_take_any_serial), x && atomic_load(&x->xfr_axfr_once));
        if (e) xfr_entry_release(e);
        CHECK_MSG(kc_rec("cold1.test.", &z) && z.state == STORE_STATE_KNOWN && z.stamp_gen == 2 && kc_copy_serial("cold1.test.") == 1, "the record after the change: %s, the stored copy's serial %u",
                  kc_recstr("cold1.test."), (unsigned)kc_copy_serial("cold1.test."));
        const int n1 = kc_count("cold1.test.");
        kc_poll(700);                                                    /* (a window: the change is over, the zone is not asked for again) */
        CHECK_MSG(kc_count("cold1.test.") == n1, "asked for %d more time(s) after the change was over", kc_count("cold1.test.") - n1);
    }
    if (kc_case("evicted", "in memory when the change comes, taken out of memory before the settings")) {
        const int64_t s = kc_new("ev.test.", 1);
        CHECK(attach_mem("ev.test.", 5000) && kc_ask("ev.test.") == 81);
        kc_sec("ev.test.", s, 2);
        CHECK(kc_want("ev.test.", 10000) != NULL);
        const int a0 = kc_ask("ev.test.");
        const bool ev = evict_zone("ev.test.");
        const int a1 = kc_ask_cold("ev.test.");
        printf("    before the settings: in memory %s; taken out %d, then %s\n", kc_str(a0), ev, kc_str(a1));
        CHECK_MSG(a0 == 81 && ev && a1 == 81, "in memory %s, taken out %d, then %s (want 192.0.2.81), %s", kc_str(a0), ev, kc_str(a1), kc_recstr("ev.test."));
        if (in_memory("ev.test.")) CHECK(evict_zone("ev.test."));
        const bool f = kc_finish("ev.test.", s, 20000);
        const int b = kc_ask_after("ev.test.", 10000);
        CHECK_MSG(f && b == 81, "after the change: done %d, %s (want 192.0.2.81), %s", f, kc_str(b), kc_recstr("ev.test."));
    }
    if (kc_case("refused", "the settings of the secondary are refused (no masters): the zone goes on as the primary it was, and a later version with masters is taken")) {
        const int64_t s = kc_new("rej.test.", 1);
        kc_sec("rej.test.", s, 2);
        kc_send_sec(kc_want("rej.test.", 10000), s, NULL);
        const int n = kc_count("rej.test.");
        kc_other("rejo.test.", "while a zone with refused settings waits");
        /* nothing polls: the scan of the store ends, and the zone is not asked for again by itself */
        bool on = true;
        const int64_t t0 = mono_ms();
        while (mono_ms() - t0 < 3000 && (db_ingest_fill_scan(&on), on)) kc_poll(20);
        const int64_t te = mono_ms() + 6000;
        while (mono_ms() < te) kc_poll(50);                              /* (a window: longer than the pause of a failed round) */
        const int a = kc_ask_cold("rej.test."), k = kc_secondary("rej.test.");
        printf("    refused: %s, entry %d, %s, asked for again %d time(s), the scan of the store on %d\n", kc_str(a), k, kc_recstr("rej.test."), kc_count("rej.test.") - n, on);
        CHECK_MSG(a == 81 && k == 0 && kc_rec("rej.test.", &z) && z.state == STORE_STATE_STORED, "refused settings: %s (want 192.0.2.81), entry %d (want 0), %s", kc_str(a), k, kc_recstr("rej.test."));
        CHECK_MSG(!on && kc_count("rej.test.") == n, "refused settings are polled: asked for again %d time(s) in 6 s, the scan of the store on %d", kc_count("rej.test.") - n, on);
        /* asked for again when the configuration changed (a key may be defined now), and by a reload of the zone, which says why it is refused */
        db_ingest_config_changed();
        kc_req_t *r2 = kc_want("rej.test.", 10000);
        CHECK_MSG(r2 != NULL, "a new configuration: the settings were not asked for again");
        kc_send_sec(r2, s, NULL);
        kc_poll(200);
        db_reload_result_t rr;
        kc_send_sec(kc_reload("rej.test.", s, 2), s, NULL);
        const bool have = kc_reload_result(&rr);
        CHECK_MSG(have && !rr.ok && kc_ask_cold("rej.test.") == 81, "a reload of the refused zone: answered %d, ok %d, '%s'", have, rr.ok, rr.text);
        kc_sec("rej.test.", s, 3);
        const bool f = kc_finish("rej.test.", s, 20000);
        const int b = kc_ask_after("rej.test.", 10000);
        CHECK_MSG(f && b == 81, "the next version: done %d, %s (want 192.0.2.81), %s", f, kc_str(b), kc_recstr("rej.test."));
    }
    if (kc_case("reload-refused", "a version that was refused, with the stamp that it has: `karictl reload <zone>` reads it again and says why, whoever refused it")) {
        static const struct { const char *zone, *what, *why; int how; bool sec, was_sec; } c[6] = {
            { "rr1.test.", "a primary that the loader refuses for what it is", "no SOA", 0, false, false }, { "rr2.test.", "a primary over a limit of the loader", "max-zone-records", 1, false, false },
            { "rr3.test.", "a primary that the Backend refuses", "", 2, false, false }, { "rr4.test.", "a primary that becomes a secondary, without masters", "", 3, true, false },
            { "rr5.test.", "a secondary, without masters", "", 3, true, true }, { "rr7.test.", "a secondary that the loader refuses", "no SOA", 0, true, true } };
        for (int i = 0; i < 6; i++) {
            const char *const zn = c[i].zone;
            const int kind = c[i].sec ? KDB_ZK_SECONDARY : KDB_ZK_PRIMARY;
            const int64_t s = kc_new(zn, 1);
            if (c[i].was_sec) CHECK(kc_become(zn, s));
            kc_change(zn, s, KDB_CH_UPSERT, kind, 3, false);
            db_reload_result_t rr;
            for (int k = 0; k < 2; k++) {                                /* 0: it is refused; 1: the reload, and it is refused again */
                kc_req_t *const r = k ? kc_reload_kind(zn, s, 3, kind) : kc_want(zn, 10000);
                CHECK_MSG(r != NULL, "%s (%s): %s", zn, c[i].what, k ? "the reload does not read it" : "not asked for");
                if (c[i].how == 0) kc_send_failed(r, false);
                else if (c[i].how == 1) kc_send_limit(r);
                else if (c[i].how == 2) kc_send_pri_bad(r, s, 2);
                else kc_send_sec(r, s, NULL);
                if (k == 0) {
                    /* (what the loader refuses is marked in the record; what the Backend refuses is held without a mark, for that the loop is a window) */
                    for (int w = 0; w < 400 && !(kc_rec(zn, &z) && (z.flags & STORE_F_REJECTED_NEW)); w++) kc_poll(5);
                    if (c[i].how < 2) CHECK_MSG(z.flags & STORE_F_REJECTED_NEW, "%s (%s): not marked as refused: the case shows nothing, %s", zn, c[i].what, kc_recstr(zn));
                }
            }
            bool have = kc_reload_result(&rr);
            printf("    %s: '%s'\n", c[i].what, rr.text);
            CHECK_MSG(have && !rr.ok && strstr(rr.text, "unchanged") == NULL && strstr(rr.text, c[i].why) != NULL, "%s (%s), refused, a reload: answered %d, ok %d, '%s' (want the reason)", zn, c[i].what, have, rr.ok, rr.text);
            /* ... and when what was wrong is no more (a limit, a key: the stamp is the same) */
            kc_req_t *const r = kc_reload_kind(zn, s, 3, kind);
            if (c[i].sec) kc_send_sec(r, s, KC_MASTERS);
            else kc_send_pri(r, s, 2);
            have = kc_reload_result(&rr);
            CHECK_MSG(r != NULL && have && rr.ok && strstr(rr.text, "unchanged") == NULL, "%s (%s), a reload that reads a good one: answered %d, ok %d, '%s'", zn, c[i].what, have, rr.ok, rr.text);
            if (!c[i].sec) CHECK_MSG(kw_stored(zn, 2, 10000), "%s: %s", zn, kc_recstr(zn));
            CHECK_MSG(kc_rec(zn, &z) && !(z.flags & STORE_F_REJECTED_NEW), "%s (%s) was read and is good: still marked as refused, %s", zn, c[i].what, kc_recstr(zn));
        }
        CHECK(kc_scan_over(10000));
        /* a version that is not refused and has the stamp of the record is not read again */
        db_reload_result_t rr;
        const int64_t s = kc_new("rr6.test.", 1);
        const int n6 = kc_count("rr6.test.");
        const uint64_t id = db_ingest_reload(false, "default", "rr6.test.", false);
        kdb_msg_t m;
        bool got = false;
        while (id && !got && ch_next(&g_kmain, &m, ANSWER_WAIT_MS)) got = m.type == KDB_T_RELOAD_REQ && m.u.reload_req.request_id == id;
        g_kreq = id;
        g_kforce = true;
        kc_pri("rr6.test.", s, 1);
        g_kforce = false;
        g_kreq = 0;
        const bool have = kc_reload_result(&rr);
        kc_poll(300);
        CHECK_MSG(got && have && rr.ok && strstr(rr.text, "unchanged") != NULL && kc_count("rr6.test.") == n6, "a reload of a zone that did not change: answered %d, ok %d, '%s', asked for %d time(s) (want 0)", have, rr.ok, rr.text,
                  kc_count("rr6.test.") - n6);
        /* the root zone has no record in the store that says that it was refused */
        const int64_t sr = ++g_ksid;
        kc_change(".", sr, KDB_CH_UPSERT, KDB_ZK_PRIMARY, 1, false);
        kc_send_failed(kc_want(".", 10000), false);
        CHECK(kc_scan_over(10000));
        kc_poll(500);                                                    /* (a window: the answer is taken; nothing that can be read says so) */
        kc_req_t *const r0 = kc_reload_kind(".", sr, 1, KDB_ZK_PRIMARY);
        CHECK_MSG(r0 != NULL, "the root zone, refused: the reload does not read it");
        kc_send_failed(r0, false);
        const bool have0 = kc_reload_result(&rr);
        CHECK_MSG(have0 && !rr.ok && strstr(rr.text, "no SOA") != NULL, "the root zone, refused, a reload: answered %d, ok %d, '%s' (want the reason)", have0, rr.ok, rr.text);
        kc_change(".", sr, KDB_CH_DELETE, 0, 0, false);
        for (int i = 0; i < g_nkz;) {                                    /* (the table of the test's database has few places) */
            char zn[64];
            if (strncmp(g_kz[i].name, "rr", 2) != 0) { i++; continue; }
            snprintf(zn, sizeof(zn), "%s", g_kz[i].name);
            kc_change(zn, g_kz[i].sid, KDB_CH_DELETE, 0, 0, false);
        }
    }
    if (kc_case("refused-old", "settings that are refused for a version the database has changed again: the newer one is not marked refused")) {
        const int64_t s = kc_new("ro.test.", 1);
        kc_sec("ro.test.", s, 2);
        kc_req_t *r = kc_want("ro.test.", 10000);
        kc_sec("ro.test.", s, 3);
        kc_send_sec(r, s, NULL);
        const bool f = kc_finish("ro.test.", s, 20000);
        const int b = kc_ask_after("ro.test.", 10000);
        CHECK_MSG(f && b == 81, "the newer version: done %d, %s (want 192.0.2.81), %s", f, kc_str(b), kc_recstr("ro.test."));
    }
    if (kc_case("forced", "a reload of the zone while it waits for the settings, with the stamp it has: it goes on answering, and the change is made")) {
        const int64_t s = kc_new("fo.test.", 1);
        kc_sec("fo.test.", s, 2);
        CHECK(kc_want("fo.test.", 10000) != NULL);
        g_kforce = true;
        kc_sec("fo.test.", s, 2);
        g_kforce = false;
        const int a = kc_ask_cold("fo.test.");
        const bool f = kc_finish("fo.test.", s, 20000);
        const int b = kc_ask_after("fo.test.", 10000);
        CHECK_MSG(a == 81 && f && b == 81, "before the settings %s, done %d, after %s (want 192.0.2.81), %s", kc_str(a), f, kc_str(b), kc_recstr("fo.test."));
    }
    if (kc_case("reload", "the change comes with `karictl reload <zone>`: its answer waits for the settings; late settings (changed back, deleted meanwhile) make no secondary")) {
        db_reload_result_t rr;
        kdb_msg_t m;
        const int64_t s = kc_new("rl.test.", 1);
        kc_req_t *r = kc_reload("rl.test.", s, 2);
        const int a = kc_ask_cold("rl.test.");
        CHECK_MSG(r && a == 81 && !p_result(&g_kmain, &m, 300), "while the reload waits: asked for %d, %s (want 192.0.2.81)", r != NULL, kc_str(a));
        kc_send_sec(r, s, KC_MASTERS);
        bool have = kc_reload_result(&rr);
        CHECK_MSG(have && rr.ok && strstr(rr.text, "applied") != NULL, "the reload: answered %d, ok %d, '%s'", have, rr.ok, rr.text);
        const bool f = kc_finish("rl.test.", s, 20000);
        const int b = kc_ask_after("rl.test.", 10000);
        CHECK_MSG(f && b == 81, "after the reload: done %d, %s (want 192.0.2.81), %s", f, kc_str(b), kc_recstr("rl.test."));
        /* refused: karictl says why, and the zone is the primary it was */
        const int64_t sr = kc_new("rlr.test.", 1);
        kc_send_sec(kc_reload("rlr.test.", sr, 2), sr, NULL);
        have = kc_reload_result(&rr);
        const int ar = kc_ask_cold("rlr.test.");
        CHECK_MSG(have && !rr.ok && ar == 81 && kc_secondary("rlr.test.") == 0, "a reload with refused settings: answered %d, ok %d, '%s', %s (want 192.0.2.81), entry %d (want 0)", have, rr.ok, rr.text, kc_str(ar),
                  kc_secondary("rlr.test."));
        /* (refused settings are not polled: the operator reloads the zone once they are right) */
        kc_send_sec(kc_reload("rlr.test.", sr, 2), sr, KC_MASTERS);
        have = kc_reload_result(&rr);
        CHECK_MSG(have && rr.ok, "the reload after the settings were put right: answered %d, ok %d, '%s'", have, rr.ok, rr.text);
        CHECK(kc_finish("rlr.test.", sr, 20000));
        /* changed back: recorded by another thread (the reconcile thread, a lookup's answer) while the reload waits */
        const int64_t sb = kc_new("rlb.test.", 1);
        r = kc_reload("rlb.test.", sb, 2);
        CHECK(kc_move("rlb.test.", sb, KDB_ZK_PRIMARY, 3) > 0);
        for (int i = 0; i < g_nkz; i++)
            if (strcmp(g_kz[i].name, "rlb.test.") == 0) { g_kz[i].kind = KDB_ZK_PRIMARY; g_kz[i].gen = 3; g_kz[i].time = 30; }
        kc_send_sec(r, sb, KC_MASTERS);
        have = kc_reload_result(&rr);
        const int ab = kc_ask_cold("rlb.test."), kb = kc_secondary("rlb.test.");
        CHECK_MSG(have && ab == 81 && kb != 1, "changed back during the reload: answered %d '%s', %s (want 192.0.2.81), entry %d (1: the late settings made it a secondary), %s", have, rr.text, kc_str(ab), kb,
                  kc_recstr("rlb.test."));
        kc_send_pri(kc_want("rlb.test.", 20000), sb, 2);
        CHECK_MSG(wait_rec(db_store_handle(), "rlb.test", STORE_STATE_STORED, 2, 3, false, 10000), "the primary's next version: %s", kc_recstr("rlb.test."));
        /* deleted */
        const int64_t sd = kc_new("rld.test.", 1);
        r = kc_reload("rld.test.", sd, 2);
        CHECK(db_recon_delete("default", sd, "rld.test.") > 0);
        for (int i = 0; i < g_nkz; i++)
            if (strcmp(g_kz[i].name, "rld.test.") == 0) { g_kz[i] = g_kz[--g_nkz]; break; }
        kc_send_sec(r, sd, KC_MASTERS);
        have = kc_reload_result(&rr);                                    /* (the settings have been looked at when it comes) */
        CHECK_MSG(have && kc_secondary("rld.test.") == -1 && !kc_rec("rld.test.", &z), "deleted during the reload: answered %d '%s', entry %d (want -1), %s", have, rr.text, kc_secondary("rld.test."), kc_recstr("rld.test."));
    }
    if (kc_case("back", "the type is changed back before the settings come: the late settings do nothing, the zone stays a primary")) {
        const int64_t s = kc_new("back.test.", 1);
        kc_sec("back.test.", s, 2);
        kc_req_t *r = kc_want("back.test.", 10000);
        kc_pri("back.test.", s, 3);
        kc_send_sec(r, s, KC_MASTERS);
        kc_req_t *r2 = kc_want("back.test.", 20000);                     /* (asked for again: what came was not for this version) */
        const int a = kc_ask_cold("back.test."), k = kc_secondary("back.test.");
        printf("    the late settings came: %s, entry %d, asked for again %d\n", kc_str(a), k, r2 != NULL);
        CHECK_MSG(r2 && k != 1 && a == 81, "the late settings: %s (want 192.0.2.81), entry %d (1: they made it a secondary), asked for again %d, %s", kc_str(a), k, r2 != NULL, kc_recstr("back.test."));
        kc_send_pri(r2, s, 2);
        CHECK_MSG(wait_rec(db_store_handle(), "back.test", STORE_STATE_STORED, 2, 3, false, 10000), "the primary's next version: %s", kc_recstr("back.test."));
        const int b = kc_ask_cold("back.test.");
        CHECK_MSG(b == 82 && kc_secondary("back.test.") == 0, "a primary again: %s (want 192.0.2.82), entry %d", kc_str(b), kc_secondary("back.test."));
    }
    if (kc_case("deleted", "the zone is deleted before the settings come: it does not come back")) {
        const int64_t s = kc_new("del.test.", 1);
        kc_sec("del.test.", s, 2);
        kc_req_t *r = kc_want("del.test.", 10000);
        kc_change("del.test.", s, KDB_CH_DELETE, 0, 0, false);
        kc_send_sec(r, s, KC_MASTERS);
        int k = -1;
        bool rec = false;
        for (int i = 0; i < 60 && k == -1 && !rec; i++) {                /* (a window: it must not come) */
            usleep(10000);
            k = kc_secondary("del.test.");
            rec = kc_rec("del.test.", &z);
        }
        CHECK_MSG(k == -1 && !rec, "a deleted zone came back: entry %d, %s", k, kc_recstr("del.test."));
    }
    if (kc_case("held", "the signed version of the zone is held for the signer when the zone becomes a secondary")) {
        const int64_t s = kc_new("held.test.", 1);
        kc_change("held.test.", s, KDB_CH_UPSERT, KDB_ZK_PRIMARY, 2, true);
        CHECK_MSG(kc_rec("held.test.", &z) && (z.flags & STORE_F_SIGNER_HELD), "%s", kc_recstr("held.test."));
        kc_sec("held.test.", s, 3);
        CHECK(kc_want("held.test.", 10000) != NULL);
        const int a = kc_ask_cold("held.test.");
        CHECK_MSG(a == 81 && kc_rec("held.test.", &z) && !(z.flags & STORE_F_SIGNER_HELD), "before the settings: %s (want 192.0.2.81), %s", kc_str(a), kc_recstr("held.test."));
        const bool f = kc_finish("held.test.", s, 20000);
        const int b = kc_ask_after("held.test.", 10000);
        CHECK_MSG(f && b == 81, "after the change: done %d, %s (want 192.0.2.81), %s", f, kc_str(b), kc_recstr("held.test."));
    }
    if (kc_case("memory", "no memory to bring the zone in for the change: it stays a primary and the change is made later")) {
        extern _Atomic bool db_store_test_validate_oom;
        const int64_t s = kc_new("oom.test.", 1);
        kc_sec("oom.test.", s, 2);
        kc_req_t *r = kc_want("oom.test.", 10000);
        const int n = kc_count("oom.test.");
        atomic_store(&db_store_test_validate_oom, true);
        kc_send_sec(r, s, KC_MASTERS);
        int k = -1;
        for (int i = 0; i < 100 && k != 1; i++) {                        /* (a window of a second: the zone must not become a secondary without its data) */
            usleep(10000);
            k = kc_secondary("oom.test.");
        }
        atomic_store(&db_store_test_validate_oom, false);
        kc_other("oomo.test.", "while a zone without memory waits");
        const int a = kc_ask_cold("oom.test.");
        printf("    without memory: entry %d, then %s, %s\n", k, kc_str(a), kc_recstr("oom.test."));
        CHECK_MSG(k != 1 && a == 81 && kc_rec("oom.test.", &z) && z.state == STORE_STATE_STORED && !(z.flags & STORE_F_REJECTED_NEW), "no memory for the attach: entry %d (1: a secondary without data), %s (want 192.0.2.81), %s",
                  k, kc_str(a), kc_recstr("oom.test."));
        const bool f = kc_finish("oom.test.", s, 30000);
        const int b = kc_ask_after("oom.test.", 10000);
        CHECK_MSG(f && b == 81 && kc_count("oom.test.") > n, "the change made later: done %d, %s (want 192.0.2.81), asked for again %d time(s), %s", f, kc_str(b), kc_count("oom.test.") - n,
                  kc_recstr("oom.test."));
    }
    if (kc_case("unreadable", "the image of the primary cannot be brought in: for good (its settings text is missing, a read error that lasts), or for lack of memory")) {
        static const struct { const char *zone; int cause; } c[3] = { { "ur1.test.", STORE_ATT_ERR_OTHER }, { "ur2.test.", STORE_ATT_ERR_IO }, { "ur3.test.", STORE_ATT_ERR_MEMORY } };
        for (int i = 0; i < 3; i++) {
            const int64_t s = kc_new(c[i].zone, 1);
            kc_sec(c[i].zone, s, 2);
            kc_req_t *r = kc_want(c[i].zone, 10000);
            atomic_store(&db_store_test_attach_calls, 0);
            atomic_store(&db_store_test_attach_cause, c[i].cause);
            kc_send_sec(r, s, KC_MASTERS);
            if (i < 2) {
                const bool f = kc_finish(c[i].zone, s, 20000);
                const int calls = atomic_load(&db_store_test_attach_calls);
                atomic_store(&db_store_test_attach_cause, 0);
                CHECK_MSG(f, "%s: an image that cannot be used keeps the zone a primary without data (%d attaches), %s", c[i].zone, calls, kc_recstr(c[i].zone));
                if (kc_secondary(c[i].zone) == 1) kc_transfer(c[i].zone, 3);
                const int b = kc_ask_after(c[i].zone, 10000);
                CHECK_MSG(b == 83, "%s after the first transfer: %s (want 192.0.2.83)", c[i].zone, kc_str(b));
            } else {
                for (int t = 0; t < 1000 && atomic_load(&db_store_test_attach_calls) == 0; t++) usleep(5000);
                usleep(200000);                                          /* (a window: ten tries two milliseconds apart are over) */
                const int calls = atomic_load(&db_store_test_attach_calls);
                atomic_store(&db_store_test_attach_cause, 0);
                const int a = kc_ask_cold(c[i].zone);
                CHECK_MSG(calls == 1 && a == 81 && kc_secondary(c[i].zone) == 0, "%s: no memory: tried %d times for one answer of the loader (want 1), %s (want 192.0.2.81)", c[i].zone, calls, kc_str(a));
                CHECK(kc_finish(c[i].zone, s, 30000));
            }
        }
    }
    if (kc_case("nomem", "the commit of the secondary has no memory: it stays a primary and the change is made later")) {
        const int64_t s = kc_new("nm.test.", 1);
        kc_sec("nm.test.", s, 2);
        kc_req_t *r = kc_want("nm.test.", 10000);
        atomic_store(&g_kch_calls, 0);
        atomic_store(&g_kch_left, 1);
        atomic_store(&g_kch_mode, KCH_NOMEM);
        atomic_store(&db_ingest_test_handover_hook, kc_hook);
        kc_send_sec(r, s, KC_MASTERS);
        for (int i = 0; i < 2000 && (atomic_load(&g_kch_calls) < 1 || atomic_load(&dbreg_test_commit_nomem) > 0); i++) usleep(5000);
        const int a = kc_ask_cold("nm.test."), k = kc_secondary("nm.test.");
        CHECK_MSG(atomic_load(&g_kch_calls) == 1 && atomic_load(&dbreg_test_commit_nomem) == 0 && a == 81 && k == 0, "no memory for the commit: reached %d, %s (want 192.0.2.81), entry %d (want 0), %s",
                  atomic_load(&g_kch_calls), kc_str(a), k, kc_recstr("nm.test."));
        const bool f = kc_finish("nm.test.", s, 30000);
        const int b = kc_ask_after("nm.test.", 10000);
        atomic_store(&g_kch_mode, KCH_NONE);
        atomic_store(&db_ingest_test_handover_hook, NULL);
        CHECK_MSG(f && b == 81, "the change made later: done %d, %s (want 192.0.2.81), %s", f, kc_str(b), kc_recstr("nm.test."));
    }
    if (kc_case("busy", "the primary is changed after every copy (UPDATEs) for longer than the tries of one settings message: it stays a primary and the change is made later")) {
        const int64_t s = kc_new("busy.test.", 1);
        CHECK(attach_mem("busy.test.", 5000));
        kc_sec("busy.test.", s, 2);
        kc_req_t *r = kc_want("busy.test.", 10000);
        atomic_store(&g_kch_calls, 0);
        atomic_store(&g_kch_left, 55);                                   /* (a settings message is tried 50 times: HANDOVER_TRIES) */
        atomic_store(&g_kch_mode, KCH_BUSY);
        atomic_store(&db_ingest_test_handover_hook, kc_hook);
        kc_send_sec(r, s, KC_MASTERS);
        for (int i = 0; i < 2000 && atomic_load(&g_kch_calls) < 50; i++) usleep(5000);
        usleep(100000);
        const int calls = atomic_load(&g_kch_calls), k = kc_secondary("busy.test."), a = kc_ask("busy.test.");
        printf("    copied %d times, entry %d, %s\n", calls, k, kc_str(a));
        CHECK_MSG(calls == 50 && k == 0 && a == 81, "a busy primary: copied %d times (want 50), entry %d (want 0), %s (want 192.0.2.81), %s", calls, k, kc_str(a), kc_recstr("busy.test."));
        const bool f = kc_finish("busy.test.", s, 30000);
        const int b = kc_ask_after("busy.test.", 10000);
        atomic_store(&g_kch_mode, KCH_NONE);
        atomic_store(&db_ingest_test_handover_hook, NULL);
        CHECK_MSG(f && b == 81, "the change made later: done %d, %s (want 192.0.2.81), copied %d times, %s", f, kc_str(b), atomic_load(&g_kch_calls), kc_recstr("busy.test."));
    }
    if (kc_case("busy-big", "the same with a zone whose copy takes a while: the ingest thread does not copy it for longer than a second or two at once")) {
        const int64_t s = kc_new("bbig.test.", 1);
        CHECK(attach_mem("bbig.test.", 5000));
        kc_sec("bbig.test.", s, 2);
        kc_req_t *r = kc_want("bbig.test.", 10000);
        const int n = kc_count("bbig.test.");
        atomic_store(&g_kch_calls, 0);
        atomic_store(&g_kch_left, 49);
        atomic_store(&g_kch_ms, 200);
        atomic_store(&g_kch_mode, KCH_BUSY);
        atomic_store(&db_ingest_test_handover_hook, kc_hook);
        kc_send_sec(r, s, KC_MASTERS);
        kc_req_t *r2 = kc_want("bbig.test.", 30000);
        const int calls = atomic_load(&g_kch_calls);
        atomic_store(&g_kch_ms, 0);
        printf("    copied %d times of 200 ms, then asked for again %d\n", calls, r2 != NULL);
        CHECK_MSG(r2 && calls >= 1 && calls <= 7, "copied %d times of 200 ms in one go (want 1 to 7: a second, and the last), asked for again %d time(s)", calls, kc_count("bbig.test.") - n);
        atomic_store(&g_kch_mode, KCH_NONE);
        atomic_store(&db_ingest_test_handover_hook, NULL);
        CHECK_MSG(kc_finish("bbig.test.", s, 30000), "the change was not made later: %s", kc_recstr("bbig.test."));
    }
    if (kc_case("moved", "the type is changed back between the copy of the data and the commit: no secondary is made")) {
        const int64_t s = kc_new("mv.test.", 1);
        CHECK(attach_mem("mv.test.", 5000));
        kc_sec("mv.test.", s, 2);
        kc_req_t *r = kc_want("mv.test.", 10000);
        g_kch_zone = "mv.test.";
        g_kch_sid = s;
        atomic_store(&g_kch_calls, 0);
        atomic_store(&g_kch_left, 1);
        atomic_store(&g_kch_mode, KCH_MOVE);
        atomic_store(&db_ingest_test_handover_hook, kc_hook);
        kc_send_sec(r, s, KC_MASTERS);
        kc_req_t *r2 = kc_want("mv.test.", 20000);
        atomic_store(&g_kch_mode, KCH_NONE);
        atomic_store(&db_ingest_test_handover_hook, NULL);
        const int k = kc_secondary("mv.test."), a = kc_ask_cold("mv.test.");
        CHECK_MSG(atomic_load(&g_kch_calls) == 1 && r2 && k == 0 && a == 81, "changed back in the window: the window %d, asked for again %d, entry %d (want 0), %s (want 192.0.2.81), %s",
                  atomic_load(&g_kch_calls), r2 != NULL, k, kc_str(a), kc_recstr("mv.test."));
        kc_send_pri(r2, s, 2);
        CHECK_MSG(wait_rec(db_store_handle(), "mv.test", STORE_STATE_STORED, 2, 3, false, 10000) && kc_ask_cold("mv.test.") == 82, "a primary again: %s, %s", kc_str(kc_ask("mv.test.")), kc_recstr("mv.test."));
    }
    if (kc_case("moved-late", "the type is changed back after the commit, before the record is the memory of a secondary: the database's version is asked for")) {
        const bool have = &db_ingest_test_handover_done_hook != NULL;
        CHECK_MSG(have, "this build has no step between the handover and the change of the record");
        if (have) {
            const int64_t s = kc_new("ml.test.", 1);
            kc_sec("ml.test.", s, 2);
            kc_req_t *r = kc_want("ml.test.", 10000);
            g_kch_zone = "ml.test.";
            g_kch_sid = s;
            atomic_store(&g_kcd_calls, 0);
            atomic_store(&g_kcd_mode, KCD_MOVE);
            atomic_store(&db_ingest_test_handover_done_hook, kc_done_hook);
            kc_send_sec(r, s, KC_MASTERS);
            kc_req_t *r2 = kc_want("ml.test.", 20000);
            atomic_store(&db_ingest_test_handover_done_hook, NULL);
            CHECK_MSG(atomic_load(&g_kcd_calls) == 1 && atomic_load(&g_kcd_claimed) == 1 && atomic_load(&g_kcd_stored) == 1, "the window: %d, transfers held %d, the old image there %d", atomic_load(&g_kcd_calls),
                      atomic_load(&g_kcd_claimed), atomic_load(&g_kcd_stored));
            CHECK_MSG(r2 && kc_rec("ml.test.", &z) && z.stamp_gen == 3 && (z.state == STORE_STATE_STORED || (!(z.flags & STORE_F_NONSTORE) && kc_copy_serial("ml.test.") == 1)),
                      "the version of the database is asked for %d, %s (want stamp 3, and data for a restart before it comes: the old image, or the copy of the secondary)",
                      r2 != NULL, kc_recstr("ml.test."));
            kc_send_pri(r2, s, 2);
            int b = KC_DROP;                                             /* (the answers are looked at, not the record: the secondary is a zone of the heap directory, and the primary that replaces it may stay one) */
            for (int i = 0; i < 500 && b != 82; i++) {
                snapshot_apply_db_delta();
                b = kc_ask_cold("ml.test.");
                if (b != 82) usleep(10000);
            }
            CHECK_MSG(b == 82 && kc_secondary("ml.test.") == 0, "a primary again: %s (want 192.0.2.82), entry %d", kc_str(b), kc_secondary("ml.test."));
        }
    }
    if (kc_case("update", "a dynamic UPDATE while the zone waits for the settings: the secondary starts with the data as changed")) {
        const int64_t s = kc_new("upd.test.", 1);
        CHECK(attach_mem("upd.test.", 5000));
        kc_sec("upd.test.", s, 2);
        CHECK(kc_want("upd.test.", 10000) != NULL);
        zone_db_entry_t *e = dbreg_pin_entry("default", "upd.test.");
        zone_image_t *img = zone_img("upd.test.", 2);
        zone_version_t *nv = img ? zone_version_new_ext(img, dns_alloc_size(img, img->total_size), NULL, NULL) : NULL;
        CHECK(e && nv);
        if (e && nv) {
            pthread_mutex_lock(&e->writer_lock);
            atomic_store(&e->serial, 2);
            atomic_store(&e->updated, true);
            zone_install_version(e, nv, atomic_load(&e->rcu.active), false);
            pthread_mutex_unlock(&e->writer_lock);
        }
        if (e) xfr_entry_release(e);
        const int a = kc_ask("upd.test.");
        const bool f = kc_finish("upd.test.", s, 20000);
        const int b = kc_ask_after("upd.test.", 10000);
        CHECK_MSG(a == 82 && f && b == 82, "before %s, done %d, after %s (want 192.0.2.82), %s", kc_str(a), f, kc_str(b), kc_recstr("upd.test."));
    }
    if (kc_case("limit", "the data is over a limit of the configuration: it is not kept (as before), the secondary waits for its first transfer")) {
        const int64_t s = kc_new("lim.test.", 1);
        kc_sec("lim.test.", s, 2);
        CHECK(kc_want("lim.test.", 10000) != NULL);
        static server_config_t lcfg;                                     /* (the same configuration with the limit; the one in force is read by the other threads and is not written) */
        lcfg = g_kcfg;
        lcfg.generation++;
        lcfg.zv.max_records = 1;
        lcfg.zv.set |= ZV_MAX_RECORDS;
        atomic_store_explicit(&g_config_db.active, &lcfg, memory_order_release);
        const bool f = kc_finish("lim.test.", s, 20000);
        atomic_store_explicit(&g_config_db.active, &g_kcfg, memory_order_release);
        zone_db_entry_t *e = dbreg_pin_entry("default", "lim.test.");
        rcu_aux_read_lock();
        const zone_version_t *v = e ? atomic_load(&e->rcu.active) : NULL;
        const unsigned rrs = v && v->image ? (unsigned)v->image->n_rrs : 0u;
        rcu_aux_read_unlock();
        CHECK_MSG(f && e && e->is_secondary && rrs == 0, "over max-records: done %d, secondary %d, %u records kept (want 0), %s", f, e && e->is_secondary, rrs, kc_recstr("lim.test."));
        if (e) xfr_entry_release(e);
    }
    if (kc_case("consumer", "a primary that becomes a catalog consumer: its image goes at once, as before")) {
        const int64_t s = kc_new("con.test.", 1);
        kc_change("con.test.", s, KDB_CH_UPSERT, KDB_ZK_CATALOG, 2, false);
        CHECK_MSG(kc_rec("con.test.", &z) && z.state == STORE_STATE_KNOWN && (z.flags & STORE_F_NONSTORE), "%s (want KNOWN, NONSTORE)", kc_recstr("con.test."));
        kc_req_t *r = kc_want("con.test.", 10000);
        CHECK(r != NULL);
        kc_send_failed(r, false);                                        /* (a request that is never answered is made again for ever, and would be one of the cases that follow) */
        kc_change("con.test.", s, KDB_CH_DELETE, 0, 0, false);
    }
}

/* the zones that phase 1 leaves and phase 2 finds (the source ids are those of phase 1, made in this order on an empty store) */
static const char *const g_kr_zone[4] = { "r1.test.", "r3.test.", "r4.test.", "r2.test." };
#define KR_SID(i) (3001 + (i))
static void kc_leave(void) {
    for (int i = 0; i < 4; i++) CHECK(kc_new(g_kr_zone[i], 1) == KR_SID(i));
    /* r3: a secondary whose first transfer has come (serial 3) */
    kc_sec("r3.test.", KR_SID(1), 2);
    CHECK(kc_finish("r3.test.", KR_SID(1), 20000));
    kc_transfer("r3.test.", 3);
    /* r4: refused settings */
    kc_sec("r4.test.", KR_SID(2), 2);
    kc_send_sec(kc_want("r4.test.", 10000), KR_SID(2), NULL);
    /* r1: the change is recorded, the settings have not come */
    kc_sec("r1.test.", KR_SID(0), 2);
    CHECK(kc_want("r1.test.", 10000) != NULL);
    /* r2: the process ends between the handover and the change of the record */
    kc_sec("r2.test.", KR_SID(3), 2);
    kc_req_t *r = kc_want("r2.test.", 10000);
    const bool have = &db_ingest_test_handover_done_hook != NULL;
    CHECK_MSG(have, "this build has no step between the handover and the change of the record: r2 goes through the whole change");
    g_kch_zone = "r2.test.";
    if (have) {
        atomic_store(&g_kcd_mode, KCD_EXIT);
        atomic_store(&db_ingest_test_handover_done_hook, kc_done_hook);
    }
    kc_send_sec(r, KR_SID(3), KC_MASTERS);
    if (have) {
        /* kc_done_hook() ends the process from the ingest thread.  Nothing is judged here meanwhile: the record says "secondary" before the hook runs, and the hook counts the failures itself */
        for (int t = 0; t < 600 && atomic_load(&g_kcd_calls) == 0; t++) usleep(100000);
        const bool reached = atomic_load(&g_kcd_calls) != 0;
        for (int t = 0; reached && t < 1200; t++) usleep(100000);
        CHECK_MSG(false, "r2: the process goes on: the handover %s", reached ? "was reached 120 s ago" : "was not reached in 60 s");
        return;
    }
    CHECK(kc_finish("r2.test.", KR_SID(3), 20000));
}

static void kc_restarted(void) {
    for (int i = 0; i < 4; i++) printf("    after the restart, no loader: %-9s %s, the secondary's copy serial %u\n", g_kr_zone[i], kc_recstr(g_kr_zone[i]), (unsigned)kc_copy_serial(g_kr_zone[i]));
    const int a1 = kc_ask_cold("r1.test."), a4 = kc_ask_cold("r4.test.");
    CHECK_MSG(a1 == 81, "r1, stopped before the settings came: %s (want 192.0.2.81), %s", kc_str(a1), kc_recstr("r1.test."));
    CHECK_MSG(a4 == 81, "r4, its settings were refused: %s (want 192.0.2.81), %s", kc_str(a4), kc_recstr("r4.test."));
    int a2 = KC_DROP, a3 = KC_DROP;
    bool old3 = false;
    for (int i = 0; i < 1000 && (a2 != 81 || a3 != 83); i++) {           /* (the copies of the secondaries are restored by the ingest thread) */
        snapshot_apply_db_delta();
        a2 = kc_ask_cold("r2.test.");
        a3 = kc_ask("r3.test.");
        old3 |= a3 == 81;
        if (a2 != 81 || a3 != 83) usleep(10000);
    }
    CHECK_MSG(a2 == 81, "r2, stopped between the handover and the record: %s (want 192.0.2.81), %s", kc_str(a2), kc_recstr("r2.test."));
    CHECK_MSG(a3 == 83 && !old3, "r3, stopped after its first transfer: %s (want the transferred 192.0.2.83), the old data was served %d, %s", kc_str(a3), old3, kc_recstr("r3.test."));
    kc_hello();
    static const int want[4] = { 81, 83, 81, 81 };
    for (int i = 0; i < 4; i++) {
        const bool rej = i == 2;
        const bool f = rej || kc_finish(g_kr_zone[i], KR_SID(i), 20000);
        const int b = rej ? kc_ask_cold(g_kr_zone[i]) : kc_ask_after(g_kr_zone[i], 10000);
        CHECK_MSG(f && b == want[i] && kc_secondary(g_kr_zone[i]) == (rej ? 0 : 1), "%s with the loader: done %d, %s (want 192.0.2.%d), entry %d, %s", g_kr_zone[i], f, kc_str(b), want[i],
                  kc_secondary(g_kr_zone[i]), kc_recstr(g_kr_zone[i]));
    }
}

/* phases 3 and 4: every write of the store on the way fails once, with and without a transfer after it, and the process ends.  After the restart, with no loader: (a) the zone answers with some data of it;
 * (b) when the data of a transfer was stored, the data it had as a primary never comes back. */
enum { KL_COPY = 0, KL_COPY_XFR, KL_COPY_XFR_FAIL, KL_REC, KL_REC_XFR, KL_REC_XFR_FAIL, KL_MOVED, KL_MOVED_XFR, KL_OPEN, KL_N };
static const struct { const char *zone, *what; int want; bool never_old; } g_kl[KL_N] = {
    { "w1.test.", "the copy was not stored", 81, false },
    { "w2.test.", "the copy was not stored, the first transfer was", 83, true },
    { "w3.test.", "neither the copy nor the first transfer was stored", 81, false },
    { "w4.test.", "the record was not changed", 81, false },
    { "w5.test.", "the record was not changed, the first transfer was stored", 83, true },
    { "w6.test.", "the record was not changed, not at the end of the first transfer either", 83, true },
    { "w7.test.", "the type was changed back before the record was", 81, false },
    { "w8.test.", "the type was changed back before the record was, then a transfer came", 83, true },
    { "w9.test.", "the record could not be marked before the change", 81, false },
};
static void kl_leave(void) {
    for (int i = 0; i < KL_N; i++) {
        const char *zn = g_kl[i].zone;
        const int64_t s = kc_new(zn, 1);
        const bool moved = i == KL_MOVED || i == KL_MOVED_XFR;
        if (i == KL_COPY || i == KL_COPY_XFR) atomic_store(&xfr_store_test_put_fail, 1);
        if (i == KL_COPY_XFR_FAIL) atomic_store(&xfr_store_test_put_fail, 2);
        if (i == KL_REC || i == KL_REC_XFR) atomic_store(&db_store_test_ho_fail[DBHO_DONE], 1);
        if (i == KL_REC_XFR_FAIL) atomic_store(&db_store_test_ho_fail[DBHO_DONE], 2);
        if (i == KL_OPEN) atomic_store(&db_store_test_ho_fail[DBHO_OPEN], 1);
        if (moved) {
            g_kch_zone = zn;
            g_kch_sid = s;
            atomic_store(&g_kcd_calls, 0);
            atomic_store(&g_kcd_mode, KCD_MOVE);
            atomic_store(&db_ingest_test_handover_done_hook, kc_done_hook);
        }
        if (i == KL_OPEN) {                                              /* (no secondary is made) */
            kc_sec(zn, s, 2);
            kc_send_sec(kc_want(zn, 10000), s, KC_MASTERS);
            for (int t = 0; t < 1000 && atomic_load(&db_store_test_ho_fail[DBHO_OPEN]) > 0; t++) usleep(5000);
            CHECK_MSG(atomic_load(&db_store_test_ho_fail[DBHO_OPEN]) == 0 && kc_secondary(zn) == 0, "%s (%s): the write was made %d, entry %d (want 0)", zn, g_kl[i].what,
                      atomic_load(&db_store_test_ho_fail[DBHO_OPEN]) == 0, kc_secondary(zn));
            atomic_store(&db_store_test_ho_fail[DBHO_OPEN], 0);
        } else {
            CHECK_MSG(kc_become(zn, s), "%s (%s): entry %d, %s", zn, g_kl[i].what, kc_secondary(zn), kc_recstr(zn));
        }
        if (moved) {
            atomic_store(&db_ingest_test_handover_done_hook, NULL);
            CHECK(atomic_load(&g_kcd_calls) == 1);
        }
        const int a = kc_ask_after(zn, 10000);
        CHECK_MSG(a == 81 || i == KL_OPEN, "%s (%s): %s (want 192.0.2.81)", zn, g_kl[i].what, kc_str(a));
        if (i == KL_COPY_XFR || i == KL_REC_XFR || i == KL_REC_XFR_FAIL) kc_transfer(zn, 3);
        if (i == KL_COPY_XFR_FAIL || i == KL_MOVED_XFR) kc_transfer_x(zn, 3, false);
        CHECK_MSG(atomic_load(&xfr_store_test_put_fail) == 0, "%s (%s): %d write(s) of the copy were not made", zn, g_kl[i].what, atomic_load(&xfr_store_test_put_fail));
        atomic_store(&xfr_store_test_put_fail, 0);
        atomic_store(&db_store_test_ho_fail[DBHO_DONE], 0);
        printf("    %s, %s: %s, the copy serial %u\n", zn, g_kl[i].what, kc_recstr(zn), (unsigned)kc_copy_serial(zn));
    }
}
static void kl_restarted(void) {
    int a[KL_N];
    bool old[KL_N] = { false };
    for (int i = 0; i < KL_N; i++) a[i] = KC_DROP;
    const int64_t t0 = mono_ms();
    for (int left = KL_N; left > 0 && mono_ms() - t0 < 15000;) {
        left = 0;
        snapshot_apply_db_delta();
        for (int i = 0; i < KL_N; i++) {
            zref_t zr;
            rcu_aux_read_lock();                                         /* (a zone of the store that is not in memory is brought in, as for a query) */
            const bool cold = zref_find_exact(snapshot_find_view(acquire_zone_snapshot(), "default"), g_kl[i].zone, &zr) && !zr.entry;
            rcu_aux_read_unlock();
            a[i] = cold ? kc_ask_cold(g_kl[i].zone) : kc_ask(g_kl[i].zone);
            old[i] |= a[i] == 81;
            left += a[i] != g_kl[i].want;
        }
        if (left) usleep(10000);
    }
    for (int i = 0; i < KL_N; i++)
        CHECK_MSG(a[i] == g_kl[i].want && !(g_kl[i].never_old && old[i]), "%s, %s; after the restart: %s (want 192.0.2.%d), the old data was served %d, %s, the copy serial %u", g_kl[i].zone, g_kl[i].what,
                  kc_str(a[i]), g_kl[i].want, old[i], kc_recstr(g_kl[i].zone), (unsigned)kc_copy_serial(g_kl[i].zone));
}

/* phases 5 and 6: a secondary becomes a primary and the process ends, before the new body or after it.  After the restart, with no loader, the zone answers with the newest data of it that was stored */
enum { KN_COPY = 0, KN_XFR, KN_REC, KN_BODY, KN_N };
static const struct { const char *zone, *what; int want; } g_kn[KN_N] = {
    { "n1.test.", "no transfer had come, the new body has not come", 81 },
    { "n2.test.", "a transfer had come, the new body has not come", 83 },
    { "n3.test.", "the same, and the record still had the image of the first primary", 83 },
    { "n4.test.", "a transfer had come, the new body is here", 80 },
};
#define KN_SID(i) (3001 + (i))
static void kn_leave(void) {
    for (int i = 0; i < KN_N; i++) {
        const char *zn = g_kn[i].zone;
        CHECK(kc_new(zn, 1) == KN_SID(i));
        if (i == KN_REC) atomic_store(&db_store_test_ho_fail[DBHO_DONE], 2);
        CHECK_MSG(kc_become(zn, KN_SID(i)), "%s (%s): entry %d, %s", zn, g_kn[i].what, kc_secondary(zn), kc_recstr(zn));
        if (i != KN_COPY) kc_transfer(zn, 3);
        atomic_store(&db_store_test_ho_fail[DBHO_DONE], 0);
        kc_pri(zn, KN_SID(i), 3);
        kc_req_t *r = kc_want(zn, 10000);
        CHECK_MSG(r != NULL, "%s (%s): the body of the primary was not asked for", zn, g_kn[i].what);
        int a;
        if (i == KN_BODY) kc_send_pri(r, KN_SID(i), 4);
        CHECK_MSG(kc_until(zn, g_kn[i].want, 10000, &a), "%s (%s): %s (want 192.0.2.%d)", zn, g_kn[i].what, kc_str(a), g_kn[i].want);
    }
    usleep(1000000);                                                     /* (a window: the passes over the copies.  What is left is what a server has that stops a second later) */
    kc_settle();
    for (int i = 0; i < KN_N; i++) printf("    %s, %s: %s, the copy serial %u\n", g_kn[i].zone, g_kn[i].what, kc_recstr(g_kn[i].zone), (unsigned)kc_copy_serial(g_kn[i].zone));
}
static void kn_restarted(void) {
    int a[KN_N] = { 0 };
    bool other[KN_N] = { false };
    const int64_t t0 = mono_ms();
    for (int left = KN_N; left > 0 && mono_ms() - t0 < 10000;) {
        left = 0;
        snapshot_apply_db_delta();
        for (int i = 0; i < KN_N; i++) {
            a[i] = kc_ask_stored(g_kn[i].zone);
            other[i] |= a[i] >= 80 && a[i] != g_kn[i].want;
            left += a[i] != g_kn[i].want;
        }
        if (left) usleep(10000);
    }
    for (int i = 0; i < KN_N; i++)
        CHECK_MSG(a[i] == g_kn[i].want && !other[i], "%s, %s; after the restart: %s (want 192.0.2.%d), older data was served %d, %s, the copy serial %u", g_kn[i].zone, g_kn[i].what, kc_str(a[i]),
                  g_kn[i].want, other[i], kc_recstr(g_kn[i].zone), (unsigned)kc_copy_serial(g_kn[i].zone));
    /* the loader is back: the change is made */
    kc_hello();
    for (int i = 0; i < KN_BODY; i++) {
        int b;
        kc_send_pri(kc_want(g_kn[i].zone, 10000), KN_SID(i), 4);
        CHECK_MSG(kc_until(g_kn[i].zone, 80, 10000, &b) && kc_secondary(g_kn[i].zone) == 0, "%s with the loader: %s (want 192.0.2.80), entry %d (want 0), %s", g_kn[i].zone, kc_str(b),
                  kc_secondary(g_kn[i].zone), kc_recstr(g_kn[i].zone));
    }
}

/* phases 7 and 8: the store did not take the new version of a primary, and the process ends before it did.  After the restart, with no loader, the zone answers with what is on disk; with the loader the change is made */
enum { KW_SEC = 0, KW_PRI, KW_XFR, KW_FULL, KW_LEFT, KW_N };
static const struct { const char *zone, *what; int now, after; uint32_t serial; } g_kwz[KW_N] = {
    { "w1.test.", "a secondary that became a primary", 80, 83, 4 },
    { "w2.test.", "a changed primary", 82, 81, 2 },
    { "w3.test.", "a secondary that became a primary, and a transfer ended after that", 80, 81 /* (serial 5) */, 4 },
    { "w4.test.", "a changed primary, the store is full", 82, 81, 2 },
    { "w5.test.", "a primary that became a secondary with the copy of an earlier life still there, and the write of its copy failed", 80, 80, 4 },
};
#define KW_SID(i) (3001 + (i))
static void kw_leave(void) {
    zone_db_entry_t *old = NULL;
    for (int i = 0; i < KW_N; i++) {
        const char *zn = g_kwz[i].zone;
        CHECK(kc_new(zn, 1) == KW_SID(i));
        if (i == KW_PRI || i == KW_FULL) {
            CHECK(attach_mem(zn, 5000));
            continue;
        }
        if (i == KW_LEFT) {
            kw_leftover(zn, KW_SID(i));
            atomic_store(&xfr_store_test_del_fail, 0);
            atomic_store(&xfr_store_test_put_fail, 1);
            kc_sec(zn, KW_SID(i), 4);
            kc_send_sec(kc_want(zn, 10000), KW_SID(i), KC_MASTERS);
            CHECK_MSG(kc_finish(zn, KW_SID(i), 20000), "%s (%s): %s", zn, g_kwz[i].what, kc_recstr(zn));
            continue;
        }
        CHECK(kc_become(zn, KW_SID(i)));
        kc_transfer(zn, 3);
        if (i == KW_XFR) old = dbreg_pin_entry("default", zn);
    }
    kc_pri(g_kwz[KW_FULL].zone, KW_SID(KW_FULL), 3);
    kc_req_t *rf = kc_want(g_kwz[KW_FULL].zone, 10000);                  /* (asked for now, answered when the store is full) */
    CHECK(rf != NULL);
    atomic_store(&g_kw_err, -EIO);
    for (int i = 0; i < KW_FULL; i++) {
        const char *zn = g_kwz[i].zone;
        int a;
        kc_pri(zn, KW_SID(i), 3);
        kc_send_pri(kc_want(zn, 10000), KW_SID(i), g_kwz[i].serial);
        CHECK_MSG(kc_until(zn, g_kwz[i].now, 10000, &a), "%s (%s): %s (want 192.0.2.%d)", zn, g_kwz[i].what, kc_str(a), g_kwz[i].now);
    }
    if (old) {
        kw_transfer_end(old, g_kwz[KW_XFR].zone, 5);
        xfr_entry_release(old);
    }
    {                                                                    /* (from here to the end of the process: full, the writes that failed before are made again too) */
        int a;
        kw_full(true);
        atomic_store(&g_kw_err, 0);
        kc_send_pri(rf, KW_SID(KW_FULL), g_kwz[KW_FULL].serial);
        CHECK_MSG(kc_until(g_kwz[KW_FULL].zone, g_kwz[KW_FULL].now, 10000, &a), "%s (%s): %s (want 192.0.2.%d)", g_kwz[KW_FULL].zone, g_kwz[KW_FULL].what, kc_str(a), g_kwz[KW_FULL].now);
        usleep(3000000);
    }
    usleep(1000000);                                                     /* (the journal and the passes over the copies, as in kn_leave(); the store is full: the journal is not waited for) */
    for (int i = 0; i < KW_N; i++) {
        const int a = kc_ask(g_kwz[i].zone);
        printf("    %s, %s: %s, %s, the copy serial %u\n", g_kwz[i].zone, g_kwz[i].what, kc_str(a), kc_recstr(g_kwz[i].zone), (unsigned)kc_copy_serial(g_kwz[i].zone));
        CHECK_MSG(a == g_kwz[i].now, "%s (%s) before the restart: %s (want 192.0.2.%d)", g_kwz[i].zone, g_kwz[i].what, kc_str(a), g_kwz[i].now);
    }
}
static void kw_restarted(void) {
    int a[KW_N] = { 0 };
    const int64_t t0 = mono_ms();
    for (int left = KW_N; left > 0 && mono_ms() - t0 < 10000;) {
        left = 0;
        snapshot_apply_db_delta();
        for (int i = 0; i < KW_N; i++) {
            a[i] = kc_ask_stored(g_kwz[i].zone);
            left += a[i] != g_kwz[i].after;
        }
        if (left) usleep(10000);
    }
    for (int i = 0; i < KW_N; i++)
        CHECK_MSG(a[i] == g_kwz[i].after, "%s, %s; after the restart: %s (want 192.0.2.%d), %s, the copy serial %u", g_kwz[i].zone, g_kwz[i].what, kc_str(a[i]), g_kwz[i].after, kc_recstr(g_kwz[i].zone),
                  (unsigned)kc_copy_serial(g_kwz[i].zone));
    kc_hello();
    for (int i = 0; i < KW_N; i++) {
        const char *zn = g_kwz[i].zone;
        int b;
        if (i == KW_LEFT) {
            const bool f = kc_finish(zn, KW_SID(i), 20000);
            b = kc_ask_after(zn, 10000);
            CHECK_MSG(f && b == 80, "%s with the loader: a secondary %d, %s (want 192.0.2.80), %s", zn, f, kc_str(b), kc_recstr(zn));
            continue;
        }
        kc_req_t *r = kc_want(zn, 10000);
        CHECK_MSG(r != NULL, "%s with the loader: the version of the database was not asked for, %s", zn, kc_recstr(zn));
        kc_send_pri(r, KW_SID(i), g_kwz[i].serial);
        CHECK_MSG(kc_until(zn, g_kwz[i].now, 10000, &b) && kw_stored(zn, g_kwz[i].serial, 10000), "%s with the loader: %s (want 192.0.2.%d), %s", zn, kc_str(b), g_kwz[i].now, kc_recstr(zn));
        if (i == KW_SEC || i == KW_XFR) CHECK_MSG(kw_copy_gone(zn, 10000), "%s: the copy is still there, serial %u", zn, (unsigned)kc_copy_serial(zn));
    }
}

/* ---- what a third review found ---- */
static void kt_forget(const char *zone) {                                /* (the database of the test does not have the zone any more) */
    for (int i = 0; i < g_nkz; i++)
        if (strcmp(g_kz[i].name, zone) == 0) { g_kz[i] = g_kz[--g_nkz]; break; }
}
/* every answer that was sent before has been worked on: a body sent after them on the same stream is in the store */
static void kt_barrier(void) {
    static int64_t sid;
    static uint32_t v;
    if (!sid) {
        sid = kc_new("ktb.test.", ++v);
        return;
    }
    v++;
    kc_pri("ktb.test.", sid, v);
    kc_send_pri(kc_want("ktb.test.", 10000), sid, v);
    CHECK_MSG(kw_stored("ktb.test.", v, 10000), "the body after the others: %s", kc_recstr("ktb.test."));
}

/* a primary becomes a secondary whose first copy is not written, and the type is changed back while the copy of its transfer (serial 3) is: the record is to lose the image of before the transfer, and nfail writes of
 * such a record fail */
static int64_t kt_overtaken(const char *zone, int nfail) {
    const int64_t s = kc_new(zone, 1);
    atomic_store(&xfr_store_test_put_fail, 1);
    CHECK(kc_become(zone, s));
    atomic_store(&xfr_store_test_put_fail, 0);
    g_kw_move_sid = s;
    g_kw_move_known = nfail;
    t_kw_move = zone;
    kc_transfer_x(zone, 3, false);
    store_zone_t z;
    CHECK_MSG(t_kw_move == NULL && atomic_load(&g_kw_known) == nfail - 1 && kc_rec(zone, &z) && z.state == STORE_STATE_STORED && kc_copy_serial(zone) == 3,
              "%s: the write that fails was not reached (%d left of %d), %s, the copy serial %u: the case shows nothing", zone, atomic_load(&g_kw_known), nfail, kc_recstr(zone), (unsigned)kc_copy_serial(zone));
    t_kw_move = NULL;
    return s;
}

/* the zone is deleted as by the end of a pass (the reconcile thread) right before the records lock is taken for it */
static const char *_Atomic g_ktc_zone;
static int64_t g_ktc_sid;
static void kt_commit_hook(int where, const char *zone) {
    const char *zn = atomic_load(&g_kw_zone);
    t_kw_zone = where == 1 && zn && strcmp(zone, zn) == 0;
    zn = atomic_load(&g_ktc_zone);
    if (where != 0 || !zn || strcmp(zone, zn) != 0 || !atomic_compare_exchange_strong(&g_ktc_zone, &zn, NULL)) return;
    (void)db_recon_delete("default", g_ktc_sid, zone);
}

/* the case `deleted-install`: as kc_look_hook(), for a primary that is in memory.  The hook holds the entry itself, so that the install that goes on has it, and looks at what else does */
static int64_t g_kti_sid;
static _Atomic int g_kti_refs, g_kti_deleted;
static zone_db_entry_t *_Atomic g_kti_entry;
static void kt_look_hook(zone_db_entry_t *e) {
    if (strcmp(e->domain, "di.test.") != 0 || atomic_exchange(&g_kti_deleted, 0) != -1) return;
    xfr_entry_hold(e);
    atomic_store(&g_kti_entry, e);
    const int r = dbreg_delete("default", "di.test.", g_kti_sid);
    for (int i = 0; i < 3; i++) {
        snapshot_apply_db_delta();
        gc_snapshot_wait_idle();
        wait_retired();
    }
    atomic_store(&g_kti_refs, (int)atomic_load(&e->snapshot_refs) - 1);
    atomic_store(&g_kti_deleted, r);
}

/* the loader answers while the writes fail; true: the version came to its write, and that failed */
static bool kw_send_failing(kc_req_t *r, const char *zone, int64_t sid, uint32_t serial) {
    atomic_store(&g_kw_zone, zone);
    const int n = atomic_load(&g_kw_zone_tries);
    kc_send_pri(r, sid, serial);
    for (int i = 0; i < 2000 && atomic_load(&g_kw_zone_tries) == n; i++) usleep(5000);
    const bool ok = atomic_load(&g_kw_zone_tries) != n;
    atomic_store(&g_kw_zone, NULL);
    return ok;
}

static void kt_cases(void) {
    store_zone_t z;
    if (kc_case("np-primary", "the settings of a secondary are asked for and the body of a primary is the answer: it is not installed when the zone has changed again, or is gone")) {
        const int64_t s = kc_new("np1.test.", 1);
        CHECK(kc_become("np1.test.", s));
        kc_transfer("np1.test.", 3);
        kc_sec("np1.test.", s, 9);
        kc_req_t *r = kc_want("np1.test.", 10000);
        CHECK(r != NULL);
        kc_pri("np1.test.", s, 11);                                      /* (it became a primary at 10, which is what the loader read, and its records changed at 11) */
        kc_send_pri(r, s, 2);
        kt_barrier();
        const int a = kc_ask_stored("np1.test.");
        const bool rec = kc_rec("np1.test.", &z);
        printf("    the version of 10 came after the change of 11: %s, %s\n", kc_str(a), kc_recstr("np1.test."));
        CHECK_MSG(rec && !(z.state == STORE_STATE_STORED && z.serial == 2 && !(z.flags & STORE_F_STALE)), "the version of 10 is in the store as that of 11: %s", kc_recstr("np1.test."));
        r = kc_want("np1.test.", 10000);
        CHECK_MSG(r != NULL, "the version of 11 is not asked for, %s is served (%s)", kc_str(a), kc_recstr("np1.test."));
        kc_send_pri(r, s, 4);
        int b = KC_DROP;
        CHECK_MSG(!r || kc_until("np1.test.", 80, 10000, &b), "the version of 11: %s (want 192.0.2.80)", kc_str(b));
        /* deleted: the settings were asked for by a reload */
        const int64_t s2 = kc_new("np2.test.", 1);
        CHECK(kc_become("np2.test.", s2));
        r = kc_reload("np2.test.", s2, 3);
        CHECK(db_recon_delete("default", s2, "np2.test.") > 0);
        kt_forget("np2.test.");
        kc_send_pri(r, s2, 2);
        db_reload_result_t rr;
        const bool have = kc_reload_result(&rr);
        snapshot_apply_db_delta();
        CHECK_MSG(have && kc_secondary("np2.test.") == -1 && !kc_rec("np2.test.", &z), "deleted while the body was on its way: answered %d '%s', entry %d (want -1), %s", have, rr.text,
                  kc_secondary("np2.test."), kc_recstr("np2.test."));
        (void)db_recon_delete("default", s2, "np2.test.");
    }
    if (kc_case("no-stamps", "a source without version stamps: a primary becomes a secondary while a newer body of it is wanted already: the change is not lost")) {
        /* the body is on its way */
        const int64_t s1 = kc_new("ns1.test.", 1);
        g_kunst = true;
        kc_pri("ns1.test.", s1, 0);
        kc_req_t *r = kc_want("ns1.test.", 10000);
        CHECK(r && kc_scan_over(10000));
        kc_sec("ns1.test.", s1, 0);                                      /* (the loader read the body before this) */
        CHECK(kc_scan_over(10000));
        g_kunst = false;
        kc_send_pri(r, s1, 2);
        kt_barrier();
        printf("    ns1, the body came after the change: %s\n", kc_recstr("ns1.test."));
        r = kc_want("ns1.test.", 10000);
        CHECK_MSG(r != NULL, "ns1: the settings are not asked for, the zone is a primary until the next pass: %s", kc_recstr("ns1.test."));
        kc_send_sec(r, s1, KC_MASTERS);
        CHECK_MSG(!r || kc_finish("ns1.test.", s1, 20000), "ns1: %s", kc_recstr("ns1.test."));
        /* the version in memory, which the store could not take, is written again; the request for the settings fails */
        const int64_t s2 = kc_new("ns2.test.", 1);
        CHECK(attach_mem("ns2.test.", 5000));
        g_kunst = true;
        kc_pri("ns2.test.", s2, 0);
        r = kc_want("ns2.test.", 10000);
        CHECK(r && kc_scan_over(10000));
        atomic_store(&g_kw_err, -EIO);
        kc_send_pri(r, s2, 2);
        int a = KC_DROP;
        CHECK_MSG(kc_until("ns2.test.", 82, 10000, &a), "ns2: %s (want 192.0.2.82)", kc_str(a));
        kc_sec("ns2.test.", s2, 0);
        g_kunst = false;
        r = kc_want("ns2.test.", 10000);
        CHECK_MSG(r != NULL, "ns2: the settings were not asked for at all, %s", kc_recstr("ns2.test."));
        atomic_store(&g_kw_err, 0);
        const bool w = kw_stored("ns2.test.", 2, 8000);                  /* (a window: the write is made again after 1 and 3 seconds) */
        kc_send_busy(r, s2);
        printf("    ns2, the version in memory was written again %d: %s\n", w, kc_recstr("ns2.test."));
        r = kc_want("ns2.test.", 20000);
        CHECK_MSG(r != NULL, "ns2: the settings are not asked for again, the zone is a primary until the next pass: %s", kc_recstr("ns2.test."));
        kc_send_sec(r, s2, KC_MASTERS);
        CHECK_MSG(!r || kc_finish("ns2.test.", s2, 20000), "ns2: %s", kc_recstr("ns2.test."));
    }
    if (kc_case("to-consumer", "a primary becomes a secondary whose copy cannot be stored, then a catalog consumer, which keeps no data of the primary: the image goes")) {
        const int64_t s1 = kc_new("tc1.test.", 1);
        atomic_store(&xfr_store_test_put_fail, 1);
        CHECK(kc_become("tc1.test.", s1));
        atomic_store(&xfr_store_test_put_fail, 0);
        CHECK_MSG(kc_rec("tc1.test.", &z) && z.state == STORE_STATE_STORED && (z.flags & STORE_F_NONSTORE), "tc1 before the change: %s (want STORED, NONSTORE)", kc_recstr("tc1.test."));
        kc_change("tc1.test.", s1, KDB_CH_UPSERT, KDB_ZK_CATALOG, 3, false);
        printf("    tc1, a consumer in the database: %s\n", kc_recstr("tc1.test."));
        kc_req_t *r = kc_want("tc1.test.", 10000);
        CHECK(r != NULL);
        kc_send_kind(r, s1, KC_MASTERS, KDB_ZK_CATALOG);
        kt_barrier();
        CHECK_MSG(kc_rec("tc1.test.", &z) && z.state == STORE_STATE_KNOWN && (z.flags & STORE_F_NONSTORE), "tc1: a restart makes the consumer the old primary: %s (want KNOWN, NONSTORE)", kc_recstr("tc1.test."));
        /* the settings of the consumer are the answer to the request for a body, and come before the change itself */
        const int64_t s2 = kc_new("tc2.test.", 1);
        kc_pri("tc2.test.", s2, 3);
        r = kc_want("tc2.test.", 10000);
        CHECK(r != NULL);
        kc_send_kind(r, s2, KC_MASTERS, KDB_ZK_CATALOG);
        kt_barrier();
        const int e0 = kc_secondary("tc2.test.");
        const bool k0 = kc_rec("tc2.test.", &z) && z.state == STORE_STATE_KNOWN && (z.flags & STORE_F_NONSTORE);
        printf("    tc2, before the change is recorded: entry %d, %s\n", e0, kc_recstr("tc2.test."));
        CHECK_MSG(e0 != 1 || k0, "tc2: a consumer is served and the record is the old primary's: %s", kc_recstr("tc2.test."));
        kc_change("tc2.test.", s2, KDB_CH_UPSERT, KDB_ZK_CATALOG, 4, false);
        kc_send_kind(kc_want("tc2.test.", 10000), s2, KC_MASTERS, KDB_ZK_CATALOG);
        kt_barrier();
        CHECK_MSG(kc_secondary("tc2.test.") == 1 && kc_rec("tc2.test.", &z) && z.state == STORE_STATE_KNOWN && (z.flags & STORE_F_NONSTORE), "tc2 after the change: entry %d (want 1), %s (want KNOWN, NONSTORE)",
                  kc_secondary("tc2.test."), kc_recstr("tc2.test."));
    }
    if (kc_case("overtaken-lost", "the type is changed back while the copy of the first transfer is written, and the record cannot be written then: the write is made again, and a new change does not delete the newer data")) {
        const int64_t s1 = kt_overtaken("ol1.test.", 1);
        const int64_t end = mono_ms() + 15000;
        bool known = false;
        while (!(known = kc_rec("ol1.test.", &z) && (z.state == STORE_STATE_KNOWN || (z.flags & STORE_F_NONSTORE))) && mono_ms() < end) kc_poll(50);
        CHECK_MSG(known && kc_copy_serial("ol1.test.") == 3, "ol1: 15 s later a restart would still answer with the data of before the transfer: %s (want KNOWN, or NONSTORE: the copy is served first), the copy serial %u (want 3)", kc_recstr("ol1.test."),
                  (unsigned)kc_copy_serial("ol1.test."));
        kc_pri("ol1.test.", s1, 6);
        kc_send_pri(kc_want("ol1.test.", 10000), s1, 4);
        int a = KC_DROP;
        CHECK_MSG(kc_until("ol1.test.", 80, 10000, &a), "ol1, the primary: %s (want 192.0.2.80)", kc_str(a));
        /* a secondary again, and its copy cannot be written */
        const int64_t s2 = kt_overtaken("ol2.test.", 1);
        kc_sec("ol2.test.", s2, 6);
        kc_req_t *r = kc_want("ol2.test.", 10000);
        CHECK(r != NULL);
        atomic_store(&xfr_store_test_put_fail, 1000000);
        kc_send_sec(r, s2, KC_MASTERS);
        kt_barrier();
        const uint32_t cs = kc_copy_serial("ol2.test.");
        atomic_store(&xfr_store_test_put_fail, 0);
        a = kc_ask("ol2.test.");
        CHECK_MSG(cs == 3 && a == 83, "ol2: the data of the transfer is not in the store any more: the copy serial %u (want 3), %s, answered %s (want 192.0.2.83)", (unsigned)cs, kc_recstr("ol2.test."), kc_str(a));
    }
    if (kc_case("back-full", "a secondary without a copy is to be a primary again and the store is full when the body comes: the secondary goes on answering, the only stored data stays, and the body is taken when there is room")) {
        const int64_t s = kc_new("bf.test.", 1);
        atomic_store(&xfr_store_test_put_fail, 1000000);
        CHECK(kc_become("bf.test.", s));
        kc_pri("bf.test.", s, 3);
        CHECK_MSG(kc_rec("bf.test.", &z) && z.state == STORE_STATE_STORED && (z.flags & STORE_F_NONSTORE) && (z.flags & STORE_F_KIND_CHG), "changed back: %s (want STORED, NONSTORE, CHANGES)", kc_recstr("bf.test."));
        kc_req_t *r = kc_want("bf.test.", 10000);
        CHECK(r && kc_scan_over(10000));
        kw_full(true);
        kc_send_pri(r, s, 4);
        store_stats_t ss;
        const int64_t end = mono_ms() + 10000;
        do {
            kc_poll(50);
            store_stats(db_store_handle(), &ss);
        } while (ss.space_level != 2 && mono_ms() < end);
        CHECK_MSG(ss.space_level == 2, "the store did not refuse the body in 10 s: the case shows nothing");
        usleep(300000);                                                  /* (the end of that commit) */
        snapshot_apply_db_delta();
        int a = kc_ask("bf.test.");
        CHECK_MSG(a == 81 && kc_secondary("bf.test.") == 1 && kc_rec("bf.test.", &z) && z.state == STORE_STATE_STORED && z.serial == 1, "full: %s (want 192.0.2.81), entry %d (want 1), %s (want STORED, serial 1)",
                  kc_str(a), kc_secondary("bf.test."), kc_recstr("bf.test."));
        kw_full(false);
        atomic_store(&xfr_store_test_put_fail, 0);
        r = kc_want("bf.test.", 20000);
        CHECK_MSG(r != NULL, "with room the body is not asked for in 20 s, %s", kc_recstr("bf.test."));
        kc_send_pri(r, s, 4);
        CHECK_MSG(kw_stored("bf.test.", 4, 10000) && kc_until("bf.test.", 80, 10000, &a), "with room: %s, %s (want 192.0.2.80)", kc_recstr("bf.test."), kc_str(a));
        atomic_store(&g_room_free, -1);
        atomic_store(&store_test_jr_floor, -1);
    }
    if (kc_case("root-deleted", "the root zone, a secondary, is deleted while its settings are on their way: it does not come back")) {
        const int64_t s = ++g_ksid;
        kc_change(".", s, KDB_CH_UPSERT, KDB_ZK_SECONDARY, 1, false);
        kc_req_t *r = kc_want(".", 10000);
        CHECK(r != NULL);
        CHECK(db_recon_delete("default", s, ".") > 0);                   /* (as the end of a pass, which does not wait for what is on its way) */
        kt_forget(".");
        kc_send_sec(r, s, KC_MASTERS);
        kt_barrier();
        snapshot_apply_db_delta();
        const int k = kc_secondary(".");
        CHECK_MSG(k == -1, "the deleted root zone is there: entry %d (want -1)", k);
        if (k != -1) CHECK(dbreg_delete("default", ".", s) == 1);        /* (the cases after this one ask for names that no zone has) */
        snapshot_apply_db_delta();
    }
    if (kc_case("retry-scan", "a zone whose new version finds no room is asked for again by itself: a retry is no reason to look through all the records of the store")) {
        const int64_t s = kc_new("rs.test.", 1);
        kc_pri("rs.test.", s, 3);
        kc_req_t *r = kc_want("rs.test.", 10000);
        CHECK(r && kc_scan_over(10000));
        bool on = false;
        const uint64_t n0 = db_ingest_fill_scan(&on);
        atomic_store(&g_kw_err, -ENOSPC);
        for (int i = 0; i < 3 && r; i++) {                               /* (asked for again after 1 and 2 seconds) */
            atomic_store(&g_kw_tries, 0);
            kc_send_pri(r, s, 2);
            for (int k = 0; k < 2000 && atomic_load(&g_kw_tries) == 0; k++) usleep(5000);
            CHECK_MSG(atomic_load(&g_kw_tries) > 0, "try %d: the store was not asked to write the version", i);
            if (i < 2) CHECK_MSG((r = kc_want("rs.test.", 15000)) != NULL, "not asked for again after try %d, %s", i, kc_recstr("rs.test."));
        }
        usleep(300000);                                                  /* (the answer to the last one has been looked at) */
        CHECK(kc_scan_over(5000));
        const uint64_t n = db_ingest_fill_scan(&on) - n0;
        atomic_store(&g_kw_err, 0);
        printf("    3 versions that found no room: %" PRIu64 " time(s) through the store\n", n);
        CHECK_MSG(n == 0, "every one of 3 tries started the scan of all the records: %" PRIu64 " (want 0)", n);
        kc_send_pri(kc_want("rs.test.", 20000), s, 2);
        CHECK_MSG(kw_stored("rs.test.", 2, 10000), "with room: %s", kc_recstr("rs.test."));
    }
    if (kc_case("busy-deleted", "a zone is deleted just when its failed request is to be put off: nothing is left to ask for")) {
        kdb_msg_t m;
        const int64_t s = kc_new("bd.test.", 1);
        int n_scan[2] = { 0, 0 };
        kc_req_t *r = NULL;
        for (int i = 0; i < 2; i++) {                                    /* a new configuration lets everything go that waits, and starts the scan only for that: 0: what the cases before left, 1: what this one does */
            if (i == 1) {
                kc_pri("bd.test.", s, 3);
                r = kc_want("bd.test.", 10000);
                CHECK(r && kc_scan_over(10000));
                g_ktc_sid = s;
                atomic_store(&g_ktc_zone, "bd.test.");
                kc_send_busy(r, s);
                kt_barrier();
                CHECK_MSG(atomic_load(&g_ktc_zone) == NULL && !kc_rec("bd.test.", &z), "the zone was not deleted: the case shows nothing, %s", kc_recstr("bd.test."));
                kt_forget("bd.test.");
            }
            CHECK(kc_scan_over(10000));
            while (ch_next(&g_kmain, &m, 200)) {}
            bool on = false;
            const uint64_t n0 = db_ingest_fill_scan(&on);
            db_ingest_config_changed();
            bool cfg = false;
            while (!cfg && ch_next(&g_kmain, &m, 10000)) cfg = m.type == KDB_T_CONFIG;
            CHECK_MSG(cfg, "the new configuration was not looked at");
            CHECK(kc_scan_over(10000));
            n_scan[i] = (int)(db_ingest_fill_scan(&on) - n0);
        }
        printf("    a new configuration: %d scan(s) for what was left before, %d after the case\n", n_scan[0], n_scan[1]);
        CHECK_MSG(n_scan[1] == 0, "a scan of the store waits to be made for a zone that is gone (%d)", n_scan[1]);
    }
    if (kc_case("undo-fails", "the commit of the secondary has no memory and the record cannot be put back: only the memory has the primary, and it is not taken out of it until the change is made")) {
        const int64_t s = kc_new("uf.test.", 1);
        kc_sec("uf.test.", s, 2);
        kc_req_t *r = kc_want("uf.test.", 10000);
        atomic_store(&g_kch_calls, 0);
        atomic_store(&g_kch_left, 1);
        atomic_store(&g_kch_mode, KCH_NOMEM);
        atomic_store(&db_ingest_test_handover_hook, kc_hook);
        atomic_store(&db_store_test_ho_fail[DBHO_UNDO], 1);
        kc_send_sec(r, s, KC_MASTERS);
        for (int i = 0; i < 2000 && atomic_load(&db_store_test_ho_fail[DBHO_UNDO]) > 0; i++) usleep(5000);
        const bool undo = atomic_load(&db_store_test_ho_fail[DBHO_UNDO]) == 0;
        r = kc_want("uf.test.", 15000);                                  /* (the settings are asked for again: not answered yet) */
        atomic_store(&g_kch_mode, KCH_NONE);
        atomic_store(&db_ingest_test_handover_hook, NULL);
        CHECK_MSG(undo && atomic_load(&g_kch_calls) == 1 && kc_rec("uf.test.", &z) && (z.flags & STORE_F_NONSTORE) && kc_secondary("uf.test.") == 0,
                  "no memory %d time(s), the record was not put back %d, %s, entry %d (want 0): the case shows nothing", atomic_load(&g_kch_calls), undo, kc_recstr("uf.test."), kc_secondary("uf.test."));
        const char *why;
        const int64_t end = mono_ms() + 2000;                            /* (a refusal for a moment says nothing) */
        while ((zone_retire_process(true), why = dbreg_test_evict_why("default", "uf.test.")) != NULL && !strstr(why, "pinned") && mono_ms() < end) usleep(10000);
        if (!why) wait_retired();
        const int a = kc_ask_cold("uf.test.");
        printf("    taken out of memory: %s; %s, %s\n", why ? why : "yes", kc_str(a), kc_recstr("uf.test."));
        CHECK_MSG(why != NULL && a == 81, "the only data of the zone that can be served was taken out of memory: %s (want 192.0.2.81), %s", kc_str(a), kc_recstr("uf.test."));
        kc_send_sec(r, s, KC_MASTERS);
        const bool f = kc_finish("uf.test.", s, 20000);
        const int b = kc_ask_after("uf.test.", 10000);
        CHECK_MSG(r && f && b == 81, "the change made later: done %d, %s (want 192.0.2.81), %s", f, kc_str(b), kc_recstr("uf.test."));
    }
    if (kc_case("list-full", "more zones have a version that the store did not take than the list of them has places: every one is stored once the writes work, also when the zones of the list are gone by then")) {
        atomic_store(&db_ingest_test_again_max, 1);
        for (int i = 0; i < 2; i++) {                                    /* 0: the zone that has the place is written, 1: it is deleted */
            const char *zn[2] = { i ? "lf3.test." : "lf1.test.", i ? "lf4.test." : "lf2.test." };
            int64_t s[2];
            int a = KC_DROP;
            for (int k = 0; k < 2; k++) {
                s[k] = kc_new(zn[k], 1);
                CHECK(attach_mem(zn[k], 5000));
            }
            atomic_store(&g_kw_err, -EIO);
            for (int k = 0; k < 2; k++) {
                kc_pri(zn[k], s[k], 3);
                kc_send_pri(kc_want(zn[k], 10000), s[k], 2);
                CHECK_MSG(kc_until(zn[k], 82, 10000, &a), "%s: %s (want 192.0.2.82)", zn[k], kc_str(a));
            }
            /* what the scan asked for meanwhile is answered too, with the same version: a request without an answer stays in flight, and the zone is not asked for again */
            CHECK(kc_scan_over(10000));
            kc_poll(200);
            kc_req_t *r;
            for (int k = 0; k < 2; k++)
                while ((r = kc_open(zn[k])) != NULL) CHECK_MSG(kw_send_failing(r, zn[k], s[k], 2), "%s: the version of a second answer was not written in 10 s", zn[k]);
            const int n = kc_count(zn[1]);
            if (i == 0) {
                atomic_store(&g_kw_err, 0);
                CHECK_MSG(kw_stored(zn[0], 2, 15000), "%s, which has the place: %s", zn[0], kc_recstr(zn[0]));
            } else {
                kc_change(zn[0], s[0], KDB_CH_DELETE, 0, 0, false);      /* (its place is given back at the time of its next write; a delete starts no scan) */
            }
            r = kc_want(zn[1], 30000);                                   /* (the next write of the deleted zone is as far away as the writes have failed until now) */
            CHECK_MSG(r != NULL && kc_count(zn[1]) > n, "%s, which found no place: nothing asks for it in 30 s after %s, %s", zn[1], i ? "the list was emptied" : "the writes work again", kc_recstr(zn[1]));
            if (i == 1 && r) {                                           /* (the writes fail still: it gets the place, and is written from there) */
                CHECK_MSG(kw_send_failing(r, zn[1], s[1], 2), "%s: the version was not written in 10 s", zn[1]);
                CHECK_MSG(kc_rec(zn[1], &z) && z.serial == 1 && (z.flags & STORE_F_STALE), "%s: %s (want serial 1, STALE)", zn[1], kc_recstr(zn[1]));
            } else {
                kc_send_pri(r, s[1], 2);
            }
            atomic_store(&g_kw_err, 0);
            CHECK_MSG(kw_stored(zn[1], 2, 15000), "%s: %s (want STORED, serial 2)", zn[1], kc_recstr(zn[1]));
        }
        atomic_store(&db_ingest_test_again_max, 0);
    }
    if (kc_case("limit-raised", "a new version of a primary is over a limit of the configuration: it is asked for again when the configuration changes, a version that is refused for what it is, is not")) {
        const int64_t s1 = kc_new("lr1.test.", 1), s2 = kc_new("lr2.test.", 1);
        static server_config_t lcfg;                                     /* (as in the case `limit`) */
        lcfg = g_kcfg;
        lcfg.generation++;
        lcfg.zv.max_records = 1;
        lcfg.zv.set |= ZV_MAX_RECORDS;
        kc_pri("lr1.test.", s1, 3);
        kc_pri("lr2.test.", s2, 3);
        kc_req_t *r1 = kc_want("lr1.test.", 10000), *r2 = kc_want("lr2.test.", 10000);
        CHECK(r1 && r2);
        if (!r1 || !r2) return;
        r2->done = true;
        send_bad_zone(g_kf[0], &g_ke, "lr2.test.", 2, r2->id, s2);      /* (no image of a zone: no configuration makes it right) */
        atomic_store_explicit(&g_config_db.active, &lcfg, memory_order_release);
        kc_send_pri(r1, s1, 2);
        for (int i = 0; i < 2000 && !(kc_rec("lr1.test.", &z) && (z.flags & STORE_F_REJECTED_NEW)); i++) usleep(5000);
        atomic_store_explicit(&g_config_db.active, &g_kcfg, memory_order_release);
        const bool rej1 = kc_rec("lr1.test.", &z) && (z.flags & STORE_F_REJECTED_NEW), rej2 = kc_rec("lr2.test.", &z) && (z.flags & STORE_F_REJECTED_NEW);
        const int a = kc_ask_cold("lr1.test.");
        CHECK_MSG(rej1 && rej2 && a == 81, "refused: lr1 %s, %s (want 192.0.2.81), lr2 %s", kc_recstr("lr1.test."), kc_str(a), kc_recstr("lr2.test."));
        CHECK(kc_scan_over(10000));
        db_ingest_config_changed();                                      /* (the limit is gone) */
        r1 = kc_want("lr1.test.", 10000);
        CHECK_MSG(r1 != NULL, "the version that was over the limit is not asked for in 10 s after the new configuration: %s", kc_recstr("lr1.test."));
        kc_poll(1000);
        CHECK_MSG(kc_open("lr2.test.") == NULL, "a version that no configuration makes right was asked for again");
        kc_send_pri(r1, s1, 2);
        CHECK_MSG(!r1 || kw_stored("lr1.test.", 2, 10000), "with the limit gone: %s", kc_recstr("lr1.test."));
    }
    if (kc_case("deleted-install", "a primary in memory is deleted between the look at its entry and the install of its new version: the entry is held, its memory is not given back")) {
        const int64_t s = kc_new("di.test.", 1);
        CHECK(attach_mem("di.test.", 5000));
        kc_pri("di.test.", s, 3);
        kc_req_t *r = kc_want("di.test.", 10000);
        CHECK(r != NULL);
        g_kti_sid = s;
        atomic_store(&g_kti_refs, -1);
        atomic_store(&g_kti_deleted, -1);
        atomic_store(&db_ingest_test_sec_look_hook, kt_look_hook);
        kc_send_pri(r, s, 2);
        kt_barrier();
        atomic_store(&db_ingest_test_sec_look_hook, NULL);
        snapshot_apply_db_delta();
        const int refs = atomic_load(&g_kti_refs), del = atomic_load(&g_kti_deleted), k = kc_secondary("di.test.");
        CHECK_MSG(del == 1, "the zone was not deleted in the window (%d): the case shows nothing", del);
        CHECK_MSG(refs > 0, "nothing holds the entry after the delete while the new version is installed into it (references %d, want 1): its memory would have been given back", refs);
        CHECK_MSG(k == -1 && !kc_rec("di.test.", &z), "the deleted zone is there: entry %d (want -1), %s", k, kc_recstr("di.test."));
        zone_db_entry_t *const e = atomic_exchange(&g_kti_entry, NULL);
        if (e) xfr_entry_release(e);
        kt_forget("di.test.");
    }
    if (kc_case("newer-settings", "newer settings are recorded between the commit of the secondary and the write that takes the image of the primary away: both happen")) {
        const int64_t s = kc_new("nw.test.", 1);
        g_kch_zone = "nw.test.";
        g_kch_sid = s;
        atomic_store(&g_kcd_calls, 0);
        atomic_store(&g_kcd_mode, KCD_SETTINGS);
        atomic_store(&db_ingest_test_handover_done_hook, kc_done_hook);
        CHECK(kc_become("nw.test.", s));
        atomic_store(&db_ingest_test_handover_done_hook, NULL);
        CHECK_MSG(atomic_load(&g_kcd_calls) == 1 && kc_rec("nw.test.", &z) && z.state == STORE_STATE_KNOWN && (z.flags & STORE_F_NONSTORE) && z.stamp_gen == 3, "the window %d, %s (want KNOWN, NONSTORE, stamp 3)",
                  atomic_load(&g_kcd_calls), kc_recstr("nw.test."));
        kc_req_t *r = kc_want("nw.test.", 15000);
        CHECK_MSG(r != NULL, "the newer settings are not asked for in 15 s, %s", kc_recstr("nw.test."));
        kc_send_sec(r, s, KC_MASTERS);
        kt_barrier();
        const int a = kc_ask("nw.test.");
        CHECK_MSG(a == 81 && kc_secondary("nw.test.") == 1 && kc_copy_serial("nw.test.") == 1, "%s (want 192.0.2.81), entry %d (want 1), the copy serial %u (want 1)", kc_str(a), kc_secondary("nw.test."),
                  (unsigned)kc_copy_serial("nw.test."));
    }
    if (kc_case("refused-done", "the loader refuses the settings of the new secondary before the write that takes the image of the primary away: the zone stays marked as refused")) {
        const int64_t s = kc_new("rd.test.", 1);
        const uint16_t both = STORE_F_REJECTED_NEW | STORE_F_REJ_LIMIT;
        g_kch_zone = "rd.test.";
        g_kch_sid = s;
        atomic_store(&g_kcd_calls, 0);
        atomic_store(&g_kcd_mode, KCD_REFUSED);
        atomic_store(&db_ingest_test_handover_done_hook, kc_done_hook);
        CHECK(kc_become("rd.test.", s));
        atomic_store(&db_ingest_test_handover_done_hook, NULL);
        const bool have = kc_rec("rd.test.", &z);
        CHECK_MSG(atomic_load(&g_kcd_calls) == 1 && have && z.state == STORE_STATE_KNOWN && (z.flags & STORE_F_NONSTORE) && (z.flags & both) == both,
                  "the window %d, %s, flags %#x (want KNOWN, NONSTORE and the two marks %#x)", atomic_load(&g_kcd_calls), kc_recstr("rd.test."), have ? (unsigned)z.flags : 0u, (unsigned)both);
        kc_change("rd.test.", s, KDB_CH_DELETE, 0, 0, false);
    }
    if (kc_case("settings-missing", "the record of the primary names settings whose text the store does not have: its data cannot be used, the secondary is made without it and answers after its first transfer")) {
        const int64_t s = kc_new("sg.test.", 1);
        store_t *st = db_store_handle();
        CHECK(kc_rec("sg.test.", &z));
        CHECK(store_set_digest(st, (uint16_t)store_view_id(st, "default"), "sg.test", 7, z.serial, 0x7FFFFF, z.digest, 0, 0) == 0);
        kc_sec("sg.test.", s, 2);
        CHECK_MSG(kc_finish("sg.test.", s, 40000), "no secondary in 40 s");
        if (kc_secondary("sg.test.") == 1) {
            kc_transfer("sg.test.", 3);
            const int a = kc_ask_after("sg.test.", 10000);
            CHECK_MSG(a == 83 && kc_rec("sg.test.", &z) && z.state == STORE_STATE_KNOWN, "after the transfer: %s (want 192.0.2.83), %s (want KNOWN)", kc_str(a), kc_recstr("sg.test."));
        }
    }
}

/* phases 9 and 10: the process ends and starts again, with no loader */
enum { KT_OVER = 0, KT_CONS, KT_BACK, KT_N };
static const struct { const char *zone, *what; int want; } g_ktz[KT_N] = {
    { "t1.test.", "changed back during its first transfer, and the record could not be written", 83 },
    { "t2.test.", "a secondary without a copy, then a catalog consumer (0: anything but the old data)", 0 },
    { "t3.test.", "a secondary without a copy that is to be a primary again, whose body has not come: the only stored data", 81 },
};
/* (in a process in which no write has failed yet) the first minute after the start of the machine: a write that fails is logged, at once, and every kind of failure by itself */
static void kt_first_minute(void) {
    int n[4];
    bool made = false;
    const int64_t s = kc_new("fm1.test.", 1), s2 = kc_new("fm2.test.", 1);
    /* a record that cannot be written */
    log_count("could not be written to the store");
    t_uptime_ns = 10 * 1000000000LL;
    atomic_store(&db_store_test_ho_fail[DBHO_OPEN], 1);
    CHECK(!db_store_handover_open("default", "fm1.test.", &made) && atomic_load(&db_store_test_ho_fail[DBHO_OPEN]) == 0);
    n[0] = atomic_load(&g_log_lines);
    /* the old name of a renamed zone that cannot be deleted */
    t_uptime_ns = 3 * 1000000000LL;
    t_kw_del = true;
    log_count("the old name");
    (void)kc_move("fm3.test.", s, KDB_ZK_PRIMARY, 2);
    n[1] = atomic_load(&g_log_lines);
    t_uptime_ns = 100 * 1000000000LL;                                    /* (after the first minute) */
    log_count("the old name");
    (void)kc_move("fm3.test.", s, KDB_ZK_PRIMARY, 2);
    n[2] = atomic_load(&g_log_lines);
    /* ... and no word of the store about it; 20 seconds later the store cannot delete another zone, more than a minute after its last line */
    t_uptime_ns = 300 * 1000000000LL;
    atomic_store(&db_store_test_ren_delete_fail, 1);
    (void)kc_move("fm3.test.", s, KDB_ZK_PRIMARY, 2);
    CHECK(atomic_load(&db_store_test_ren_delete_fail) == 0);
    t_uptime_ns = 320 * 1000000000LL;
    log_count("the delete of zone");
    CHECK(dbreg_delete("default", "fm2.test.", s2) < 0);
    n[3] = atomic_load(&g_log_lines);
    t_kw_del = false;
    t_uptime_ns = 0;
    log_count(NULL);
    store_zone_t z;
    CHECK_MSG(kc_rec("fm1.test.", &z) && kc_rec("fm2.test.", &z), "a delete that was to fail worked: fm1 %s, fm2 %s", kc_recstr("fm1.test."), kc_recstr("fm2.test."));
    printf("    lines of the log: a record 10 s after the start %d, an old name after 3 s %d, after 100 s %d, a zone 20 s later %d\n", n[0], n[1], n[2], n[3]);
    CHECK_MSG(n[0] == 1 && n[1] == 1, "a write that failed in the first minute after the start was not logged: the record %d, the old name %d (want 1 each)", n[0], n[1]);
    CHECK_MSG(n[2] == 1, "the line about the old name is missing, for the store's own line about the same delete: %d (want 1)", n[2]);
    CHECK_MSG(n[3] == 1, "a delete that failed was not logged, for a line about a renamed zone 20 s before: %d (want 1)", n[3]);
}

/* (before any zone waits for the store in this process: the line is written at most once a minute) the root zone, a primary: the store cannot hold it, so it does not wait for the store, and nothing is said of it */
static void kt_root(void) {
    const int64_t s = ++g_ksid;
    log_count("served from memory in a version that the store could not take");
    kc_change(".", s, KDB_CH_UPSERT, KDB_ZK_PRIMARY, 1, false);
    kc_req_t *r = kc_want(".", 10000);
    zone_image_t *img = zi_from_text(".", "$ORIGIN .\n$TTL 300\n. SOA ns1.test. host.test. 1 3600 600 86400 300\n. NS ns1.test.\nns1.test. A 192.0.2.1\n");
    CHECK(r && img);
    if (r && img) {
        r->done = true;
        zi_zone_msgs(&g_ke, 0, ".", s, 1, img, r->id, NULL, NULL, 0, 1);
        ch_send(g_kf[0], &g_ke);
    }
    zone_image_free(img);
    for (int i = 0; i < 2000 && kc_secondary(".") != 0; i++) usleep(5000);
    kt_barrier();
    const int n = atomic_load(&g_log_lines);
    log_count(NULL);
    CHECK_MSG(kc_secondary(".") == 0, "the root zone was not installed: entry %d (want 0)", kc_secondary("."));
    CHECK_MSG(n == 0, "the root zone is said to wait for the store, %d line(s)", n);
    kc_change(".", s, KDB_CH_DELETE, 0, 0, false);
    snapshot_apply_db_delta();
}

static void kt_leave(void) {
    kt_first_minute();
    kt_root();
    const int64_t s2 = kc_new(g_ktz[KT_CONS].zone, 1);
    atomic_store(&xfr_store_test_put_fail, 1);
    CHECK(kc_become(g_ktz[KT_CONS].zone, s2));
    atomic_store(&xfr_store_test_put_fail, 0);
    kc_change(g_ktz[KT_CONS].zone, s2, KDB_CH_UPSERT, KDB_ZK_CATALOG, 3, false);
    const int64_t s3 = kc_new(g_ktz[KT_BACK].zone, 1);
    atomic_store(&xfr_store_test_put_fail, 1);
    CHECK(kc_become(g_ktz[KT_BACK].zone, s3));
    atomic_store(&xfr_store_test_put_fail, 0);
    kc_pri(g_ktz[KT_BACK].zone, s3, 3);
    CHECK_MSG(kc_secondary(g_ktz[KT_BACK].zone) == 1 && kc_ask_after(g_ktz[KT_BACK].zone, 10000) == 81, "%s: entry %d (want 1), %s", g_ktz[KT_BACK].zone, kc_secondary(g_ktz[KT_BACK].zone), kc_recstr(g_ktz[KT_BACK].zone));
    (void)kt_overtaken(g_ktz[KT_OVER].zone, 1000000);                    /* (the last: none is written any more) */
    usleep(1000000);                                                     /* (a window, as in kn_leave()) */
    kc_settle();
    for (int i = 0; i < KT_N; i++) printf("    %s, %s: %s, the copy serial %u\n", g_ktz[i].zone, g_ktz[i].what, kc_recstr(g_ktz[i].zone), (unsigned)kc_copy_serial(g_ktz[i].zone));
}
static void kt_restarted(void) {
    int a[KT_N] = { 0 };
    int old[KT_N] = { 0 };
    const int64_t t0 = mono_ms();
    while (mono_ms() - t0 < 4000) {                                      /* (a window: the restores are over long before) */
        snapshot_apply_db_delta();
        for (int i = 0; i < KT_N; i++) old[i] += (a[i] = kc_ask_stored(g_ktz[i].zone)) == 81;
        usleep(10000);
    }
    for (int i = 0; i < KT_N; i++)
        CHECK_MSG((old[i] == 0 || g_ktz[i].want == 81) && (g_ktz[i].want == 0 || a[i] == g_ktz[i].want), "%s, %s; after the restart: %s (want 192.0.2.%d), the old data %d time(s), %s, the copy serial %u", g_ktz[i].zone, g_ktz[i].what,
                  kc_str(a[i]), g_ktz[i].want, old[i], kc_recstr(g_ktz[i].zone), (unsigned)kc_copy_serial(g_ktz[i].zone));
}

/* phase 11: a loader that sends its zones in batches, and a zone the store has no record of: the write fails */
static void kt_batch(void) {
    kdb_msg_t m;
    store_zone_t z;
    g_kold = true;
    kc_hello();
    atomic_store(&g_kw_err, -EIO);
    p_batch_begin(g_ka[0], &g_ke, 1, KDB_BATCH_DIFF, 0);
    send_zone(g_ka[0], &g_ke, "bn.test.", 1, 0, 4001);
    p_batch_end(g_ka[0], &g_ke, 1, 1, 0);
    const bool got = p_result(&g_kmain, &m, STORE_IO_WAIT_MS);
    snapshot_apply_db_delta();
    const int a = kc_ask_after("bn.test.", 10000);
    CHECK_MSG(got && atomic_load(&g_kw_tries) > 0 && !kc_rec("bn.test.", &z) && a == 81, "the batch: answered %d, %d write(s) failed, %s, %s (want 192.0.2.81): the case shows nothing", got,
              atomic_load(&g_kw_tries), kc_recstr("bn.test."), kc_str(a));
    const char *why = dbreg_test_evict_why("default", "bn.test.");
    printf("    the write failed, no record: %s, taken out of memory: %s\n", kc_str(a), why ? why : "yes");
    CHECK_MSG(why != NULL, "the only data of the zone was taken out of memory");
    atomic_store(&g_kw_err, 0);
    CHECK_MSG(kw_stored("bn.test.", 1, 20000), "20 s after the writes work again the zone is not in the store: %s", kc_recstr("bn.test."));
}

/* phase 12: two views with a database each, and one of them, or both, cannot be read.  The times are judged against the next try of view A ("default"): it comes no earlier than its pause after the read that
 * failed, so what view B ("other") does before it did not wait for A.  Then a scan that is held (the store threads are behind, and the fill has its share on its way): a zone of the list is tried */
enum { KV_NA = 10, KV_NB = 10, KV_NF = 6 };
typedef struct { char zn[KV_NA][32]; int64_t sid[KV_NA], failed_ms; int probes, early, many; } kv_a_t;
static void kv_view(int v) {
    g_pview = (uint16_t)v;
    g_pvname = v ? "other" : "default";
}
static kc_req_t *kv_open(const kv_a_t *a, int *n) {
    kc_req_t *r = NULL;
    int k = 0;
    for (int i = 0; i < KV_NA; i++) {
        kc_req_t *const q = kc_open(a->zn[i]);
        if (!q) continue;
        r = q;
        k++;
    }
    if (n) *n = k;
    return r;
}
static int64_t kv_pause(const kv_a_t *a) { return a->probes >= 6 ? 60000 : (int64_t)1000 << a->probes; }
/* the next try of view A: waited for */
static kc_req_t *kv_probe(kv_a_t *a) {
    kc_req_t *r = NULL;
    int n = 0;
    for (const int64_t end = mono_ms() + kv_pause(a) + 60000; !(r = kv_open(a, &n)) && mono_ms() < end;) kc_poll(20);
    if (!r) return NULL;
    a->early += mono_ms() - a->failed_ms < kv_pause(a) - 50;
    a->many += n > 1;
    return r;
}
/* all zones of A are on their way: every read fails */
static void kv_a_away(kv_a_t *a) {
    kv_view(0);
    a->probes = 0;
    a->failed_ms = mono_ms();
    for (int i = 0; i < KV_NA; i++) kc_send_failed(kc_open(a->zn[i]), true);
}
/* every request for the zones is answered until all are stored with this serial, or stop (a zone of view A is asked for), or the time is over */
static int kv_store(char (*zn)[32], const int64_t *sid, int n, uint32_t serial, const kv_a_t *stop, int ms) {
    const int64_t end = mono_ms() + ms;
    for (;;) {
        int left = 0;
        store_zone_t z;
        kc_poll(10);
        for (int i = 0; i < n; i++) {
            kc_req_t *r = kc_open(zn[i]);
            if (r) kc_send_pri(r, sid[i], serial);
            left += !(kc_rec(zn[i], &z) && z.state == STORE_STATE_STORED && z.serial == serial && !(z.flags & STORE_F_STALE));
        }
        if (left == 0 || (stop && kv_open(stop, NULL)) || mono_ms() >= end) return left;
    }
}
/* a pass of the view in hand: the zones of the test's database that are its own (by their names: va, vh: "default") */
static void kv_pass(void) {
    static pz_t z[64];
    kdb_msg_t m;
    int n = 0;
    for (int i = 0; i < g_nkz; i++)
        if ((g_kz[i].name[1] == 'a' || g_kz[i].name[1] == 'h') == (g_pview == 0)) z[n++] = g_kz[i];
    p_batch_begin(g_ka[0], &g_ke, g_kbid, KDB_BATCH_FULL, 0);
    p_manifest_begin(g_ka[0], &g_ke, g_kbid, (uint64_t)n, ++g_kcur, true);
    p_manifest_page(g_ka[0], &g_ke, g_kbid, 0, z, n);
    p_manifest_end(g_ka[0], &g_ke, g_kbid, (uint64_t)n, 0, g_kcur, true);
    p_batch_end(g_ka[0], &g_ke, g_kbid++, (uint32_t)n, 0);
    const bool ok = p_result(&g_kmain, &m, STORE_IO_WAIT_MS);
    CHECK_MSG(ok && n > 0 && m.u.batch_result.n_deleted == 0 && m.u.batch_result.n_rejected == 0, "the pass of view %u (%d zones): answered %d, deleted %u, rejected %u", (unsigned)g_pview, n, ok,
              ok ? (unsigned)m.u.batch_result.n_deleted : 0u, ok ? (unsigned)m.u.batch_result.n_rejected : 0u);
}
static _Atomic bool g_kv_hold;
static _Atomic int g_kv_in, g_kv_out;
static void kv_batch_hook(dbdir_rec_t *r) {                              /* (a store thread, before it registers what it attached: no lock is held) */
    (void)r;
    if (!atomic_load(&g_kv_hold)) return;
    atomic_fetch_add(&g_kv_in, 1);
    for (int i = 0; i < 120000 && atomic_load(&g_kv_hold); i++) usleep(1000);
    atomic_fetch_add(&g_kv_out, 1);
}
static void kv_cases(void) {
    static kv_a_t a;
    static const char *const hz[3] = { "vh0.test.", "vh1.test.", "vh2.test." };
    char bn[KV_NB][32], nn[3][32];
    int64_t bs[KV_NB], ns[3];
    g_ing_fetch_timeout_ms = 120000;                                     /* (what is on its way here stays so until it is answered) */
    for (int i = 0; i < 3; i++) (void)kc_new(hz[i], 1);                  /* (for the store threads, below) */
    for (int i = 0; i < KV_NA; i++) {
        snprintf(a.zn[i], sizeof(a.zn[i]), "va%d.test.", i);
        a.sid[i] = ++g_ksid;
        kc_pri(a.zn[i], a.sid[i], 1);
    }
    kv_view(1);
    for (int i = 0; i < 3; i++) {
        snprintf(nn[i], sizeof(nn[i]), "vn%d.test.", i);
        ns[i] = ++g_ksid;
    }
    for (int i = 0; i < KV_NB; i++) {
        snprintf(bn[i], sizeof(bn[i]), "vb%d.test.", i);
        bs[i] = ++g_ksid;
        kc_pri(bn[i], bs[i], 1);
    }
    for (int i = 0; i < KV_NA; i++) CHECK_MSG(kc_want(a.zn[i], 10000) != NULL, "%s was not asked for", a.zn[i]);
    for (int i = 0; i < KV_NB; i++) CHECK_MSG(kc_want(bn[i], 10000) != NULL, "%s was not asked for", bn[i]);
    CHECK_MSG(kc_scan_over(10000), "the scan did not end with every zone on its way: the case shows nothing");

    /* -- A alone is away: one WARNING, and its tries at their times */
    log_count("' cannot be read (");
    kv_a_away(&a);
    while (a.probes < 5) {                                               /* (after the fifth the pause is 32 seconds: the time that B has below) */
        kc_req_t *r = kv_probe(&a);
        CHECK_MSG(r != NULL, "view A is away: no try after its pause of %lld ms", (long long)kv_pause(&a));
        if (!r) return;
        a.failed_ms = mono_ms();
        a.probes++;
        kc_send_failed(r, true);
    }
    CHECK_MSG(atomic_load(&g_log_lines) == 1 && a.early == 0 && a.many == 0, "view A alone is away: %d line(s) that a database cannot be read (want 1), %d tries too early, %d of more than one zone", atomic_load(&g_log_lines), a.early, a.many);

    /* -- B is away too.  Some of its reads fail a while before the view is found away: these are due on the list first, and the next time the list looks at is the one of B's own try */
    kv_view(1);
    int bt[3] = { 0, 0, 0 };
    int64_t t0 = mono_ms(), at[3] = { 0, 0, 0 };
    for (int i = 0; i < 7; i++) kc_send_failed(kc_open(bn[i]), true);
    kc_poll(300);
    for (int i = 7; i < KV_NB; i++) kc_send_failed(kc_open(bn[i]), true);
    for (int k = 0; k < 3; k++) {                                        /* (three tries of B: after 1, 3 and 7 seconds.  Before the third the zone that was tried last is due: the list looks, and the next time is B's again) */
        kc_req_t *r = NULL;
        while (!r && !kv_open(&a, NULL) && mono_ms() - t0 < 60000) {
            kc_poll(20);
            for (int i = 0; i < KV_NB && !r; i++) r = kc_open(bn[i]);
        }
        at[k] = mono_ms() - t0;
        bt[k] = r != NULL;
        if (k == 1) {
            const int lines = atomic_load(&g_log_lines);
            CHECK_MSG(lines == 2, "both views are away: %d line(s) that a database cannot be read (want 2, one for each)", lines);
            log_count("' can be read again");
        }
        if (k < 2) kc_send_failed(r, true);
        else kc_send_pri(r, r ? bs[r->name[2] - '0'] : 0, 1);            /* (B is back) */
    }
    printf("    both views are away: B was tried %d, %d, %d after %lld, %lld, %lld ms, view A's next try is due %lld ms after its last\n", bt[0], bt[1], bt[2], (long long)at[0], (long long)at[1], (long long)at[2], (long long)kv_pause(&a));
    CHECK_MSG(bt[0] && bt[1] && bt[2], "both views are away: view A was tried before view B's tries (%d, %d, %d) came: B waits for A's time", bt[0], bt[1], bt[2]);

    /* -- B is back, A is not: B's zones are asked for at once, a change of B too, and a zone of B that fails once comes at its own time; A is not tried for it */
    int left = kv_store(bn, bs, KV_NB, 1, &a, 60000);
    CHECK_MSG(left == 0 && !kv_open(&a, NULL) && atomic_load(&g_log_lines) == 1, "view B is back: %d of its zones not stored, view A was asked for %d (want 0), %d line(s) that a database can be read again (want 1)",
              left, kv_open(&a, NULL) != NULL, atomic_load(&g_log_lines));
    t0 = mono_ms();
    kc_pri(nn[0], ns[0], 1);
    left = kv_store(&nn[0], &ns[0], 1, 1, &a, 60000);
    const int64_t t1 = mono_ms() - t0;
    CHECK_MSG(left == 0 && !kv_open(&a, NULL), "a change of view B while A is away: stored %d after %lld ms, view A was asked for %d (want stored before A's next try)", left == 0, (long long)t1, kv_open(&a, NULL) != NULL);
    kv_pass();                                                           /* (a pass of B: a plain schema makes one for every change.  It says nothing of A: kv_probe() below counts a try before its time) */
    kc_poll(500);
    CHECK_MSG(!kv_open(&a, NULL), "a pass of view B while view A is away: A's zones are asked for before its time");
    kc_pri(nn[1], ns[1], 1);
    kc_req_t *r = kc_want(nn[1], 10000);
    t0 = mono_ms();
    kc_send_failed(r, true);
    const bool first = r != NULL;
    for (r = NULL; !(r = kc_open(nn[1])) && !kv_open(&a, NULL) && mono_ms() - t0 < 60000;) kc_poll(20);
    const int64_t t2 = mono_ms() - t0;
    printf("    view A is away: a change of B was stored after %lld ms, a zone of B that failed once was asked for again after %lld ms\n", (long long)t1, (long long)t2);
    CHECK_MSG(first && r != NULL && t2 >= 950, "a zone of view B that failed once: asked for %d, again %d after %lld ms (want after its second, and before A's next try)", first, r != NULL, (long long)t2);
    left = kv_store(&nn[1], &ns[1], 1, 1, NULL, 20000);
    CHECK_MSG(left == 0, "%s is not stored", nn[1]);

    /* -- A is back */
    r = kv_probe(&a);
    CHECK_MSG(r != NULL && a.early == 0 && a.many == 0, "view A: tried %d, %d tries too early, %d of more than one zone", r != NULL, a.early, a.many);
    log_count("' can be read again");
    kv_view(0);
    left = kv_store(a.zn, a.sid, KV_NA, 1, NULL, 20000);
    CHECK_MSG(left == 0 && atomic_load(&g_log_lines) == 1, "view A is back: %d zones not stored in 20 s, %d line(s) that its database can be read again (want 1)", left, atomic_load(&g_log_lines));
    CHECK_MSG(kc_scan_over(10000), "the scan did not end");

    /* -- a zone of A whose settings are refused waits for something new: a pass of B is nothing new */
    const int64_t hs = ++g_ksid;
    kc_sec("vh9.test.", hs, 1);
    r = kc_want("vh9.test.", 10000);
    CHECK(r != NULL);
    kc_send_sec(r, hs, NULL);
    kc_poll(300);
    CHECK_MSG(kc_scan_over(10000), "the scan did not end");
    const int hn = kc_count("vh9.test.");
    kv_view(1);
    kv_pass();
    for (t0 = mono_ms(); mono_ms() - t0 < 1500;) kc_poll(50);            /* (a window) */
    CHECK_MSG(kc_count("vh9.test.") == hn, "refused settings of view A were asked for %d more time(s) after a pass of view B", kc_count("vh9.test.") - hn);
    kv_view(0);
    kc_change("vh9.test.", hs, KDB_CH_DELETE, 0, 0, false);

    /* -- A is away once more, and the loader lists A again (its database can be read): every zone of A is asked for, whatever its pause */
    for (int i = 0; i < KV_NA; i++) kc_pri(a.zn[i], a.sid[i], 5);
    for (int i = 0; i < KV_NA; i++) CHECK_MSG(kc_want(a.zn[i], 10000) != NULL, "%s was not asked for", a.zn[i]);
    CHECK_MSG(kc_scan_over(10000), "the scan did not end");
    kv_a_away(&a);
    while (a.probes < 3 && (r = kv_probe(&a)) != NULL) {
        a.failed_ms = mono_ms();
        a.probes++;
        kc_send_failed(r, true);
    }
    kc_poll(300);
    kv_view(0);
    kv_pass();
    int open = 0;
    for (t0 = mono_ms(); mono_ms() - t0 < 6000 && open < KV_NA;) {       /* (before the pause of 8 seconds is over) */
        kc_poll(20);
        (void)kv_open(&a, &open);
    }
    CHECK_MSG(a.probes == 3 && open == KV_NA, "view A is away and listed again: %d of its %d zones are asked for %lld ms after the pass", open, KV_NA, (long long)(mono_ms() - t0));
    left = kv_store(a.zn, a.sid, KV_NA, 5, NULL, 20000);
    CHECK_MSG(left == 0 && kc_scan_over(10000), "view A: %d zones are not stored", left);

    /* -- the scan is held: the store threads are behind with attaches, so that the fill makes no request above its share, which B's bodies have.  Zones are wanted, so the scan is on; a try of A cannot come from
     *    it, and is made from the list */
    for (int i = 0; i < KV_NA; i++) kc_pri(a.zn[i], a.sid[i], 6);
    kv_view(1);
    for (int i = 0; i < KV_NF; i++) kc_pri(bn[i], bs[i], 2);             /* (the share is a quarter of fetch-concurrency: 4) */
    bool all = true;
    for (int i = 0; i < KV_NA; i++) all &= kc_want(a.zn[i], 10000) != NULL;
    for (int i = 0; i < KV_NF; i++) all &= kc_want(bn[i], 10000) != NULL;
    CHECK_MSG(all && kc_scan_over(10000), "the second versions were not all asked for, or the scan did not end");
    db_store_test_batch_hook = kv_batch_hook;
    atomic_store(&g_kv_hold, true);
    int held = 0;
    for (int i = 0; i < 3; i++) {                                        /* (the two store threads take one each, the third request waits) */
        held += attach_request(hz[i]);
        for (int k = 0; i < 2 && k < 5000 && atomic_load(&g_kv_in) <= i; k++) usleep(1000);
    }
    bool behind = false, on = false;
    for (int k = 0; k < 10000 && !behind; k++) {
        uint32_t att;
        park_fg_attach(&att, &behind);
        if (!behind) usleep(1000);
    }
    CHECK_MSG(held == 3 && atomic_load(&g_kv_in) == 2 && behind, "the store threads are not held: %d requests, %d threads, behind %d: the case shows nothing", held, atomic_load(&g_kv_in), behind);
    usleep(20000);                                                       /* (the ingest thread reads it at most once a millisecond) */
    kc_pri(nn[2], ns[2], 1);                                             /* (a zone for the scan) */
    for (int k = 0; k < 10000 && (db_ingest_fill_scan(&on), !on); k++) usleep(1000);
    kc_poll(200);
    CHECK_MSG(on && kc_count(nn[2]) == 0, "the scan is not held: on %d, the zone that it would find was asked for %d time(s): the case shows nothing", on, kc_count(nn[2]));
    kv_a_away(&a);
    t0 = mono_ms();
    while (!(r = kv_open(&a, NULL)) && mono_ms() - t0 < 30000) kc_poll(20);
    on = false;
    (void)db_ingest_fill_scan(&on);
    printf("    the scan is held: view A was tried %d after %lld ms, the scan on %d, its zone asked for %d time(s)\n", r != NULL, (long long)(mono_ms() - t0), on, kc_count(nn[2]));
    CHECK_MSG(r != NULL && on && kc_count(nn[2]) == 0, "the scan is held: view A tried %d in %lld ms (want 1: a zone of the list), the scan on %d (want 1), its zone asked for %d time(s) (want 0)", r != NULL,
              (long long)(mono_ms() - t0), on, kc_count(nn[2]));
    atomic_store(&g_kv_hold, false);
    for (int k = 0; k < 10000 && atomic_load(&g_kv_out) < atomic_load(&g_kv_in); k++) usleep(1000);
    db_store_test_batch_hook = NULL;
    left = kv_store(a.zn, a.sid, KV_NA, 6, NULL, 60000);
    kv_view(1);
    left += kv_store(bn, bs, KV_NF, 2, NULL, 20000);
    left += kv_store(&nn[2], &ns[2], 1, 1, NULL, 20000);
    CHECK_MSG(left == 0, "the store threads go on and the databases can be read: %d zones are not stored", left);
    log_count(NULL);
    kv_view(0);
    g_ing_fetch_timeout_ms = 30000;
}

/* phase 13: an unlogged first fill, and the database of one of the two views goes away: the zones that came are not left without a journal until it is back */
static void kv_fill(void) {
    static kv_a_t a;
    char bn[KV_NB][32], xn[KV_NA][32];
    int64_t bs[KV_NB], xs[KV_NA];
    store_t *st = db_store_handle();
    g_ing_fetch_timeout_ms = 120000;
    if (&db_ingest_test_fill_away_ms != NULL) db_ingest_test_fill_away_ms = 2000;
    for (int i = 0; i < KV_NA; i++) {
        snprintf(a.zn[i], sizeof(a.zn[i]), "va%d.test.", i);
        a.sid[i] = ++g_ksid;
        kc_pri(a.zn[i], a.sid[i], 1);
    }
    kv_view(1);
    for (int i = 0; i < KV_NB; i++) {
        snprintf(bn[i], sizeof(bn[i]), "vb%d.test.", i);
        bs[i] = ++g_ksid;
        kc_pri(bn[i], bs[i], 1);
    }
    kv_pass();
    kv_view(0);
    kv_pass();
    for (int i = 0; i < KV_NA; i++) CHECK_MSG(kc_want(a.zn[i], 10000) != NULL, "%s was not asked for", a.zn[i]);
    CHECK_MSG(store_bulk(st) == 2, "the passes are over: store_bulk %d (want 2, an unlogged fill that goes on): the case shows nothing", store_bulk(st));
    kv_a_away(&a);
    for (int i = 0; i < KV_NA; i++) {                                    /* (zones for the scan, more than it tries in the time of this case) */
        snprintf(xn[i], sizeof(xn[i]), "wa%d.test.", i);
        xs[i] = ++g_ksid;
        kc_pri(xn[i], xs[i], 1);
    }
    kv_view(1);
    int left = kv_store(bn, bs, KV_NB, 1, NULL, 20000);
    CHECK_MSG(left == 0, "view B: %d zones are not stored", left);
    const int64_t t0 = mono_ms();
    int tried = 0;
    while (store_bulk(st) != 0 && mono_ms() - t0 < 40000) {
        kc_poll(50);
        kv_view(0);
        for (int i = 0; i < g_nkr; i++) tried += !g_kr[i].done;
        ku_fail_open();
    }
    printf("    view A is away, view B is stored: the unlogged fill %s after %lld ms, %d tries of A\n", store_bulk(st) == 0 ? "ended" : "goes on", (long long)(mono_ms() - t0), tried);
    CHECK_MSG(store_bulk(st) == 0, "the zones of view B are unlogged %lld ms after they were stored, while the database of view A is away", (long long)(mono_ms() - t0));

    /* the databases are back */
    kv_view(0);
    g_ing_fetch_timeout_ms = 3000;                                       /* (a zone that is deleted here may be the one that is tried: nobody answers for it) */
    for (int i = 0; i < KV_NA; i++) kc_change(xn[i], xs[i], KDB_CH_DELETE, 0, 0, false);
    left = kv_store(a.zn, a.sid, KV_NA, 1, NULL, 90000);
    CHECK_MSG(left == 0, "the databases can be read: %d zones are not stored", left);
    g_ing_fetch_timeout_ms = 30000;
}

/* ... and the database of view A gives no answer while all the bodies that the fill may have in flight are A's: they do not keep the zones of view B waiting for as long as they are waited for */
static void kv_late(void) {
    enum { N = 8 };
    char zn[N][32], bn[1][32] = { "xb0.test." };
    int64_t s[N], bs[1];
    if (&db_ingest_test_fill_max == NULL) {
        CHECK_MSG(false, "this build has no db_ingest_test_fill_max: not shown");
        return;
    }
    kv_view(0);
    kc_poll(100);
    ku_fail_open();                                                      /* (a request for a zone that kv_fill() deleted) */
    CHECK(kc_scan_over(10000));
    db_ingest_test_fill_max = N;
    for (int i = 0; i < N; i++) {
        snprintf(zn[i], sizeof(zn[i]), "xa%d.test.", i);
        s[i] = ++g_ksid;
        kc_pri(zn[i], s[i], 1);
    }
    for (int i = 0; i < N; i++) CHECK_MSG(kc_want(zn[i], 10000) != NULL, "%s was not asked for", zn[i]);
    kv_view(1);
    bs[0] = ++g_ksid;
    kc_pri(bn[0], bs[0], 1);
    for (const int64_t t = mono_ms(); mono_ms() - t < 1000;) kc_poll(50);      /* (a window) */
    CHECK_MSG(kc_count(bn[0]) == 0, "%s was asked for while %d bodies are in flight (the limit of the test): the case shows nothing", bn[0], N);
    g_ing_fetch_timeout_ms = 1000;
    const int64_t t0 = mono_ms();
    const bool asked = kc_want(bn[0], 15000) != NULL;
    printf("    %d bodies of view A without an answer: the zone of view B was asked for %d, after %lld ms\n", N, asked, (long long)(mono_ms() - t0));
    CHECK_MSG(asked, "%d bodies of view A that do not come keep the zone of view B waiting: not asked for in 15 s", N);
    g_ing_fetch_timeout_ms = 30000;
    db_ingest_test_fill_max = 0;
    kv_view(0);
    int left = kv_store(zn, s, N, 1, NULL, 60000);
    kv_view(1);
    left += kv_store(bn, bs, 1, 1, NULL, 60000);
    CHECK_MSG(left == 0, "the databases answer: %d zones are not stored", left);
}

/* ... and one thread of the loader reads a long queue of view A, which is asked for before the zones of view B: what comes for A is no silence of B's database.  A loader with more threads looks the same when B's
 * database is silent and A's is not, so that this holds for a longer time only */
static void kv_busy(void) {
    enum { N = 6 };
    char zn[N][32];
    int64_t s[N];
    kv_view(0);
    const int64_t so = kc_new("xaq.test.", 1);
    const int64_t so_at = mono_ms();
    kv_view(1);
    CHECK(kc_scan_over(10000));
    const int64_t ts = mono_ms();                                        /* (no request for B is older) */
    for (int i = 0; i < N; i++) {
        snprintf(zn[i], sizeof(zn[i]), "xbs%d.test.", i);
        s[i] = ++g_ksid;
        kc_pri(zn[i], s[i], 1);
    }
    for (int i = 0; i < N; i++) CHECK_MSG(kc_want(zn[i], 10000) != NULL, "%s was not asked for", zn[i]);
    log_count("the database of view 'other' cannot be read");
    g_ing_fetch_timeout_ms = 1000;
    const int64_t t0 = mono_ms();
    int64_t silence = 0, last = so_at, at = -1;
    int answers = 0, early = 0;
    while (at < 0 && mono_ms() - t0 < 60000) {
        kv_view(0);
        kc_pri("xaq.test.", so, (uint64_t)(2 + answers));
        kc_req_t *r = kc_want("xaq.test.", 1500);
        kc_send_pri(r, so, (uint32_t)(2 + answers));
        const int64_t now = mono_ms();
        if (now - last > silence) silence = now - last;
        if (r) last = now;
        answers += r != NULL;
        kc_poll(300);
        if (atomic_load(&g_log_lines) > 0) at = mono_ms() - t0;
        if (at >= 0 && at < 10000) early = 1;
    }
    printf("    view A answered %d times, the longest time without %lld ms; view B, whose requests have no answer, was taken for away after %lld ms\n", answers, (long long)silence, (long long)at);
    CHECK_MSG(early ? silence >= 4000 : answers > 5, "the database of view B was taken for away after %lld ms, while the loader answered for view A (%d times, the longest time without %lld ms; 4 s are silence)", (long long)at,
              answers, (long long)silence);
    if (silence < 4000 && at >= 0) CHECK_MSG(t0 + at - ts >= 19900 && at <= 26000, "the database of view B was taken for away %lld ms after its first request and %lld ms after its last (want 20 s: twenty times the time of a request)",
                                             (long long)(t0 + at - ts), (long long)at);
    CHECK_MSG(at >= 0, "the database of view B gave nothing for 60 s (twenty times the time of a request are 20 s), and was not taken for away while view A was answered");
    g_ing_fetch_timeout_ms = 30000;
    log_count(NULL);
    kv_view(1);
    const int left = kv_store(zn, s, N, 1, NULL, 90000);
    CHECK_MSG(left == 0, "the database of view B answers: %d zones are not stored", left);
    kv_view(0);
}

/* ... and B has more zones than may be asked for at a time: once it has been silent for the usual time no more of them are asked for, while the fill of A goes on.  gone: the requests that are out are then given up
 * without an answer, and others are asked for.  In the end the database answers, and every zone is stored */
static void kv_quiet(bool gone) {
    enum { N = 40, F = 4 };
    static char zn[N][32], an[N][32];
    int64_t s[N], as[N];
    if (&db_ingest_test_fill_max == NULL || &g_ing_fetch_gone_ms == NULL) {
        CHECK_MSG(false, "this build has no db_ingest_test_fill_max: not shown");
        return;
    }
    const char *const xar = gone ? "xah.test." : "xar.test.";
    kv_view(0);
    const int64_t so = kc_new(xar, 1);
    CHECK(kc_scan_over(10000));
    db_ingest_test_fill_max = F;
    for (int i = 0; i < N; i++) {                                        /* (by turns: the scan finds them in this order) */
        snprintf(zn[i], sizeof(zn[i]), "xb%c%02d.test.", gone ? 'g' : 'q', i);
        snprintf(an[i], sizeof(an[i]), "xa%c%02d.test.", gone ? 'g' : 'q', i);
        kv_view(1);
        s[i] = ++g_ksid;
        kc_pri(zn[i], s[i], 1);
        kv_view(0);
        as[i] = ++g_ksid;
        kc_pri(an[i], as[i], 1);
    }
    log_count("the database of view 'other' cannot be read");
    const int64_t was_gone = g_ing_fetch_gone_ms;
    g_ing_fetch_timeout_ms = 1000;
    const int64_t t0 = mono_ms();
    int answers = 0, out = 0, sat = 0, astored = 0;
    int64_t since = t0;                                                  /* the last time one more zone of B was asked for; sat: the answers of A by then */
    bool still = false;
    store_zone_t z;
    kv_view(0);
    /* (a silence of B's own is 4 s, it is away after 20 s.  Without a bound four more are asked for at least every 4 s, when those before are late, until all are: 6 s without one, whenever they begin) */
    while (!still && mono_ms() - t0 < 40000) {
        for (int i = 0; i < N; i++) {
            kc_req_t *r = kc_open(an[i]);
            if (r) kc_send_pri(r, as[i], 1);
        }
        kc_req_t *r = kc_open(xar);
        if (r || answers == 0) {
            if (r) kc_send_pri(r, so, (uint32_t)(1 + answers));
            answers++;
            kc_pri(xar, so, (uint64_t)(1 + answers));
        }
        kc_poll(100);
        int now = 0;
        for (int i = 0; i < N; i++) now += kc_count(zn[i]);
        if (now != out) {
            out = now;
            since = mono_ms();
            sat = answers;
        }
        astored = 0;
        for (int i = 0; i < N; i++) astored += kc_rec(an[i], &z) && z.state == STORE_STATE_STORED;
        still = out > 0 && mono_ms() - since >= 6000 && astored == N && answers - sat > 3;
    }
    const int lines = atomic_load(&g_log_lines);
    printf("    view B is silent: %d requests for its %d zones (%d at a time), the last after %lld ms, looked at until %lld ms; view A: %d of %d zones are stored, one more was asked for %d times, %d of them since; %d line(s)\n", out, N, F,
           (long long)(since - t0), (long long)(mono_ms() - t0), astored, N, answers, answers - sat, lines);
    CHECK_MSG(still && out < N && lines == 0, "a view that is silent: %d of %d zones asked for, the last after %lld ms (want some left, and none asked for in 6 s), %d of %d zones of view A stored, %d line(s) that the database of B cannot be read (want 0)",
              out, N, (long long)(since - t0), astored, N, lines);
    if (gone) {
        g_ing_fetch_gone_ms = 1000;                                      /* (nothing of B is on its way then) */
        int more = out;
        for (const int64_t t = mono_ms(); more == out && mono_ms() - t < 15000;) {
            kc_poll(50);
            more = 0;
            for (int i = 0; i < N; i++) more += kc_count(zn[i]);
        }
        CHECK_MSG(more > out, "the requests of view B ended without an answer, and no zone of it was asked for in 15 s");
        g_ing_fetch_gone_ms = was_gone;
    }
    g_ing_fetch_timeout_ms = 30000;
    log_count(NULL);
    kv_view(1);
    const int left = kv_store(zn, s, N, 1, NULL, 30000);
    CHECK_MSG(left == 0, "the database of view B answers: %d of %d zones are not stored after 30 s", left, N);
    db_ingest_test_fill_max = 0;
    kv_view(0);
    char one[1][32];
    snprintf(one[0], sizeof(one[0]), "%s", xar);
    CHECK_MSG(kv_store(one, &so, 1, (uint32_t)(1 + answers), NULL, 10000) == 0, "%s: its last version is not stored: %s", xar, kc_recstr(xar));
}

/* ... and it answers again while the scan is far from the end of view A's zones: the zones of B that the scan passed meanwhile do not wait for all of A's */
static void kv_back(void) {
    enum { B0 = 4, A1 = 40, B1 = 6, A2 = 160, NB = B0 + B1, NA = A1 + A2, F = 4 };
    static char bn[NB][32], an[NA][32];
    static int64_t bs[NB], as[NA];
    int na = 0, nb = 0, asked = 0, got = 0, early = 0, left = 0;
    if (&db_ingest_test_fill_max == NULL) {
        CHECK_MSG(false, "this build has no db_ingest_test_fill_max: not shown");
        return;
    }
    kv_view(0);
    CHECK(kc_scan_over(10000));
    db_ingest_test_fill_max = F;
    for (int i = 0; i < NB + NA; i++) {                                  /* in the order of the scan: B0 zones of B, A1 of A, B1 of B, A2 of A */
        const bool b = i < B0 || (i >= B0 + A1 && i < B0 + A1 + B1);
        char *const n = b ? bn[nb] : an[na];
        snprintf(n, sizeof(bn[0]), b ? "xbr%03d.test." : "xar%03d.test.", i);
        kv_view(b);
        kc_pri(n, ++g_ksid, 1);
        if (b) bs[nb++] = g_ksid;
        else as[na++] = g_ksid;
    }
    db_ingest_test_fill_max = F + 1;                                     /* (the loader answers for view A now, however long it took to get here: else nothing came for any view, and B is away at once) */
    kc_req_t *const first = kc_want(an[0], 10000);
    CHECK_MSG(first != NULL, "%s was not asked for", an[0]);
    kv_view(0);
    kc_send_pri(first, as[0], 1);
    db_ingest_test_fill_max = F;
    g_ing_fetch_timeout_ms = 1000;
    const int64_t t0 = mono_ms();
    int64_t tb = 0;
    while (mono_ms() - t0 < 60000) {                                     /* (view A: an answer in 200 ms, so that its first zones last for longer than the 4 s of a silence) */
        kc_req_t *r = NULL;
        asked = got = 0;
        for (int i = 0; i < NA; i++) {
            asked += kc_count(an[i]) > 0;
            if (!r && (r = kc_open(an[i])) != NULL) {
                kv_view(0);
                kc_send_pri(r, as[i], 1);
            }
        }
        for (int i = B0; i < NB; i++) got += kc_count(bn[i]) > 0;
        if (tb == 0 && asked >= A1 + 10) {                               /* (the scan is past the zones of B) */
            early = got;
            tb = mono_ms();
        }
        if (tb) {
            kv_view(1);
            for (int i = 0; i < NB; i++)
                if ((r = kc_open(bn[i])) != NULL) kc_send_pri(r, bs[i], 1);
            if (got == B1 || asked == NA) break;
        }
        for (const int64_t t = mono_ms(); mono_ms() - t < 200;) kc_poll(20);
    }
    printf("    view B answers while %d zones of view A are left to ask for: its %d other zones were asked for (%d of them) after %lld ms, %d of %d of A's by then\n", A2 - 10, B1, got, (long long)(tb ? mono_ms() - tb : -1), asked, NA);
    CHECK_MSG(tb && early == 0, "the scan did not pass the zones of view B (%d of %d were asked for, %d zones of view A): the case shows nothing", early, B1, asked);
    CHECK_MSG(got == B1 && asked < NA - 20, "the zones of view B that were passed: %d of %d asked for when %d of the %d zones of view A were", got, B1, asked, NA);
    g_ing_fetch_timeout_ms = 30000;
    db_ingest_test_fill_max = 0;
    kv_view(0);
    left = kv_store(an, as, NA, 1, NULL, 60000);
    kv_view(1);
    left += kv_store(bn, bs, NB, 1, NULL, 30000);
    CHECK_MSG(left == 0, "%d zones are not stored", left);
    kv_view(0);
}

/* ... and the scan has begun anew meanwhile (a zone behind it changed) and has passed zones of the view that are further up than the place where it was when the view became quiet: they are asked for too */
static void kv_anew(void) {
    enum { E = 2, O = 2, NB = E + O, NA = 60, AGAIN = 20, F = 4 };       /* in the order of the scan: E zones of B that change when B is quiet, O whose requests have no answer, the zones of A */
    static char zn[NB + NA][32];
    static int64_t s[NB + NA];
    static uint32_t ser[NB + NA];
    int left, first = 0, n2 = 0, e0[E], e1 = 0;
    if (&db_ingest_test_fill_max == NULL) {
        CHECK_MSG(false, "this build has no db_ingest_test_fill_max: not shown");
        return;
    }
    kv_view(0);
    CHECK(kc_scan_over(10000));
    for (int i = 0; i < NB + NA; i++) {
        snprintf(zn[i], sizeof(zn[i]), i < NB ? "xbw%03d.test." : "xaw%03d.test.", i);
        kv_view(i < NB);
        kc_pri(zn[i], s[i] = ++g_ksid, 1);
        ser[i] = 1;
    }
    left = kv_store(zn + NB, s + NB, NA, 1, NULL, 60000);
    kv_view(1);
    left += kv_store(zn, s, NB, 1, NULL, 30000);
    kv_view(0);
    CHECK_MSG(left == 0 && kc_scan_over(10000), "%d zones are not stored, or the scan did not end", left);
    db_ingest_test_fill_max = F;
    g_ing_fetch_timeout_ms = 1500;                                       /* (B is quiet after 6 s, away after 30 s) */
    for (int i = E; i < NB + NA; i++) {
        kv_view(i < NB);
        kc_pri(zn[i], s[i], ser[i] = 2);
    }
    for (int i = 0; i < E; i++) e0[i] = kc_count(zn[i]);
    const int64_t t0 = mono_ms();
    int64_t t1 = 0, tb = 0, te = 0;
    int c0[AGAIN] = { 0 };
    while (mono_ms() - t0 < 60000) {
        kc_req_t *r = NULL;
        kv_view(0);
        for (int i = NB; i < NB + NA && !r; i++)
            if ((r = kc_open(zn[i])) != NULL) kc_send_pri(r, s[i], ser[i]);           /* (A: an answer in 200 ms, 12 s for all of its zones) */
        if (!t1 && mono_ms() - t0 >= 8000) {                             /* (B is quiet: zones that are behind the scan change, of both views) */
            t1 = mono_ms();
            for (int i = NB; i < NB + NA; i++) first += kc_count(zn[i]) >= 2;
            for (int i = 0; i < AGAIN; i++) {
                c0[i] = kc_count(zn[NB + i]);
                kc_pri(zn[NB + i], s[NB + i], ser[NB + i] = 3);
            }
            kv_view(1);
            for (int i = 0; i < E; i++) kc_pri(zn[i], s[i], ser[i] = 2);
        }
        if (!tb) n2 = 0;
        for (int i = 0; t1 && !tb && i < AGAIN; i++) n2 += kc_count(zn[NB + i]) > c0[i];
        if (t1 && !tb && n2 >= 3) {                                      /* (the scan began anew, and is past the zones of B again: B answers) */
            for (int i = 0; i < E; i++) e1 += kc_count(zn[i]) > e0[i];
            tb = mono_ms();
        }
        if (tb) {
            kv_view(1);
            for (int i = 0; i < NB; i++)
                if ((r = kc_open(zn[i])) != NULL) kc_send_pri(r, s[i], ser[i]);
            int got = 0;
            for (int i = 0; i < E; i++) got += kc_count(zn[i]) > e0[i];
            if (got == E) { te = mono_ms(); break; }
            if (mono_ms() - tb > 20000) break;
        }
        for (const int64_t t = mono_ms(); mono_ms() - t < 200;) kc_poll(20);
    }
    printf("    the scan began anew when %d of %d zones of view A had been asked for; view B answers when %d of the changed ones were asked for again: its %d zones further up are asked for after %lld ms\n", first, NA, n2, E,
           (long long)(te ? te - tb : -1));
    CHECK_MSG(tb && e1 == 0 && first < NA && n2 < AGAIN, "the scan did not begin anew and pass the zones of view B (%d asked for, %d of %d, %d of %d): the case shows nothing", e1, first, NA, n2, AGAIN);
    CHECK_MSG(te != 0, "the zones of view B that the second round passed are not asked for in 20 s after the view answered");
    g_ing_fetch_timeout_ms = 30000;
    db_ingest_test_fill_max = 0;
    kv_view(0);
    left = 0;
    for (int i = NB; i < NB + NA; i++) left += kv_store(zn + i, s + i, 1, ser[i], NULL, 30000);
    kv_view(1);
    left += kv_store(zn, s, NB, 2, NULL, 30000);
    CHECK_MSG(left == 0, "%d zones are not stored", left);
    kv_view(0);
}

/* ... and its requests do not stay out until it is taken for away (the table is full: they are ended when they are late), while others are made all the time: the silence goes on over the times with nothing out */
static void kv_lost(void) {
    enum { N = 120 };
    static char zn[N][32];
    static int64_t s[N];
    if (&g_ing_fetch_gone_ms == NULL) {
        CHECK_MSG(false, "this build has no g_ing_fetch_gone_ms: not shown");
        return;
    }
    kv_view(0);
    const int64_t so = kc_new("xal.test.", 1);
    CHECK(kc_scan_over(10000));
    log_count("the database of view 'other' cannot be read");
    const int64_t was_gone = g_ing_fetch_gone_ms;
    g_ing_fetch_gone_ms = 1000;
    g_ing_fetch_timeout_ms = 1000;
    const int64_t t0 = mono_ms();
    int64_t at = -1, next = 0;
    int n = 0, answers = 0;
    while (at < 0 && mono_ms() - t0 < 55000) {
        if (n < N && mono_ms() >= next) {
            kv_view(1);
            snprintf(zn[n], sizeof(zn[n]), "xbl%03d.test.", n);
            s[n] = ++g_ksid;
            kc_pri(zn[n], s[n], 1);
            n++;
            next = mono_ms() + 500;
        }
        kv_view(0);
        kc_pri("xal.test.", so, (uint64_t)(2 + answers));
        kc_req_t *r = kc_want("xal.test.", 1500);
        kc_send_pri(r, so, (uint32_t)(2 + answers));
        answers += r != NULL;
        kc_poll(200);
        if (atomic_load(&g_log_lines) > 0) at = mono_ms() - t0;
    }
    printf("    the requests of view B (%d zones) are ended when they are late, view A was answered %d times: view B was taken for away after %lld ms\n", n, answers, (long long)at);
    CHECK_MSG(at >= 0 && answers > 5, "nothing came for view B in 55 s (twenty times the time of a request are 20 s), and it was not taken for away; view A was answered %d times", answers);
    g_ing_fetch_gone_ms = was_gone;
    g_ing_fetch_timeout_ms = 30000;
    log_count(NULL);
    kv_view(1);
    const int left = kv_store(zn, s, n, 1, NULL, 90000);
    CHECK_MSG(left == 0, "the database of view B answers: %d of %d zones are not stored", left, n);
    kv_view(0);
}

/* phase 19: an unlogged first fill of two views, and the database of B says nothing while the loader answers for A: the fill ends when B has been taken for away, also when nothing comes for A any more by then.
 * Phase 20: nothing comes for A either after its first body, and every zone of B was asked for before: the scan of the store has ended when B is taken for away */
static void ks_silent(bool busy) {
    enum { N = 6 };
    char an[1][32] = { "qa0.test." }, bn[N][32];
    int64_t as[1], bs[N];
    store_t *st = db_store_handle();
    if (&db_ingest_test_fill_away_ms != NULL) db_ingest_test_fill_away_ms = 2000;
    kv_view(0);
    as[0] = ++g_ksid;
    kc_pri(an[0], as[0], 1);
    kv_view(1);
    for (int i = 0; i < N; i++) {
        snprintf(bn[i], sizeof(bn[i]), "qb%d.test.", i);
        bs[i] = ++g_ksid;
        kc_pri(bn[i], bs[i], 1);
    }
    kv_pass();
    kv_view(0);
    kv_pass();
    for (int i = 0; i < N; i++) CHECK_MSG(kc_want(bn[i], 10000) != NULL, "%s was not asked for", bn[i]);
    CHECK_MSG(store_bulk(st) == 2, "the passes are over: store_bulk %d (want 2): the case shows nothing", store_bulk(st));
    log_count("the database of view 'other' cannot be read");
    g_ing_fetch_timeout_ms = 1000;
    const int64_t t0 = mono_ms();
    int64_t away = -1;
    uint32_t serial = 1;
    if (!busy) CHECK_MSG(kv_store(an, as, 1, 1, NULL, 20000) == 0, "view A: its zone is not stored");
    while (away < 0 && mono_ms() - t0 < 60000) {
        if (!busy) {
            kc_poll(100);
            if (atomic_load(&g_log_lines) > 0) away = mono_ms() - t0;
            continue;
        }
        kc_req_t *r = kc_want(an[0], 1500);
        kc_send_pri(r, as[0], serial);
        if (r) serial++;
        kc_pri(an[0], as[0], serial);
        kc_poll(300);
        if (atomic_load(&g_log_lines) > 0) away = mono_ms() - t0;
    }
    log_count(NULL);
    CHECK_MSG(away >= (busy ? 10000 : 0), "the database of view B gave nothing: away after %lld ms (want about %d s)", (long long)away, busy ? 20 : 4);
    const int64_t t1 = mono_ms();
    const int left = kv_store(an, as, 1, serial, NULL, 20000);           /* (the last change of A) */
    CHECK_MSG(left == 0, "view A: its zone is not stored");
    while (store_bulk(st) != 0 && mono_ms() - t1 < 60000) kc_poll(50);
    printf("    view B was away after %lld ms, the unlogged fill %s %lld ms later\n", (long long)away, store_bulk(st) == 0 ? "ended" : "goes on", (long long)(mono_ms() - t1));
    CHECK_MSG(store_bulk(st) == 0, "the zones that came are unlogged %lld ms after the silent database was taken for away", (long long)(mono_ms() - t1));
}

/* phase 14: an unlogged first fill, and the pass of the database ends as one that is not complete, as it does while the name of a zone cannot be read: every pass ends so until somebody repairs the name.  The bodies
 * of the zones that it listed come unlogged; then the fill is over, although no pass ended complete.  One zone is refused and has no body: that is no reason to wait
 * either, and phase 15 is the same with a pass that is complete.  Phase 16: the pass of the view is complete, and the second view is never listed (its database cannot be opened) */
static void ks_fill(bool complete, bool other) {
    const int want = complete && !other ? 2 : 1;
    enum { N = 5 };
    char zn[N][32];
    int64_t s[N];
    pz_t z[N];
    kdb_msg_t m;
    store_t *st = db_store_handle();
    if (&db_store_test_bulk_short_max_ms != NULL) db_store_test_bulk_short_max_ms = 1000;
    for (int i = 0; i < N; i++) {
        snprintf(zn[i], sizeof(zn[i]), "ks%d.test.", i);
        s[i] = ++g_ksid;
        memset(&z[i], 0, sizeof(z[i]));
        z[i].sid = s[i];
        snprintf(z[i].name, sizeof(z[i].name), "%s", zn[i]);
        z[i].kind = KDB_ZK_PRIMARY;
        z[i].stamped = true;
        z[i].gen = 1;
        z[i].time = 10;
    }
    p_batch_begin(g_ka[0], &g_ke, g_kbid, KDB_BATCH_FULL, 0);
    p_manifest_begin(g_ka[0], &g_ke, g_kbid, N, ++g_kcur, true);
    p_manifest_page(g_ka[0], &g_ke, g_kbid, 0, z, N);
    p_manifest_end(g_ka[0], &g_ke, g_kbid, N, complete ? 0 : 1, g_kcur, complete);
    p_batch_end(g_ka[0], &g_ke, g_kbid++, N, 0);
    const bool ok = p_result(&g_kmain, &m, STORE_IO_WAIT_MS);
    CHECK_MSG(ok && m.u.batch_result.n_deleted == 0, "the pass (complete %d): answered %d, deleted %u", complete, ok, ok ? (unsigned)m.u.batch_result.n_deleted : 0u);
    for (int i = 0; i < N; i++) CHECK_MSG(kc_want(zn[i], 10000) != NULL, "%s was not asked for", zn[i]);
    for (const int64_t t = mono_ms(); mono_ms() - t < 5000;) kc_poll(50);      /* (a window, longer than the bound of the test and two ticks: the bodies are on their way) */
    CHECK_MSG(store_bulk(st) == want, "the bodies of the pass are on their way: store_bulk %d (want %d, the fill goes on without a journal)", store_bulk(st), want);
    kc_send_limit(kc_open(zn[N - 1]));                                   /* (refused) */
    const int left = kv_store(zn, s, N - 1, 1, NULL, 20000);
    CHECK_MSG(left == 0, "%d zones are not stored", left);
    const int64_t t0 = mono_ms();
    while (store_bulk(st) != 0 && mono_ms() - t0 < 20000) kc_poll(50);
    printf("    every zone that the pass listed is stored, one is refused: the unlogged fill %s after %lld ms\n", store_bulk(st) == 0 ? "ended" : "goes on", (long long)(mono_ms() - t0));
    CHECK_MSG(store_bulk(st) == 0, "the store has no journal %lld ms after the zones were stored and one was refused (the pass was complete: %d, another view was never listed: %d)", (long long)(mono_ms() - t0), complete, other);
}

/* phase 17: the passes of two views end one after the other, neither complete: the fill waits for the next one from the end of the last, not of the first */
static void ks_gap(void) {
    static const char *const zn[2] = { "kg0.test.", "kg1.test." };
    int64_t t0 = 0, t1 = 0;
    kdb_msg_t m;
    store_t *st = db_store_handle();
    if (&db_store_test_bulk_short_max_ms != NULL) db_store_test_bulk_short_max_ms = 12000;         /* (the second pass has 9 s to end) */
    for (int v = 0; v < 2; v++) {
        pz_t z;
        memset(&z, 0, sizeof(z));
        z.sid = ++g_ksid;
        snprintf(z.name, sizeof(z.name), "%s", zn[v]);
        z.kind = KDB_ZK_PRIMARY;
        z.stamped = true;
        z.gen = 1;
        z.time = 10;
        kv_view(v);
        p_batch_begin(g_ka[0], &g_ke, g_kbid, KDB_BATCH_FULL, 0);
        p_manifest_begin(g_ka[0], &g_ke, g_kbid, 1, ++g_kcur, true);
        p_manifest_page(g_ka[0], &g_ke, g_kbid, 0, &z, 1);
        p_manifest_end(g_ka[0], &g_ke, g_kbid, 1, 1, g_kcur, false);
        p_batch_end(g_ka[0], &g_ke, g_kbid++, 1, 0);
        CHECK(p_result(&g_kmain, &m, STORE_IO_WAIT_MS));
        if (v) t1 = mono_ms();
        else t0 = mono_ms();
        char one[1][32];
        snprintf(one[0], sizeof(one[0]), "%s", zn[v]);
        const int left = kv_store(one, &z.sid, 1, 1, NULL, 20000);
        CHECK_MSG(left == 0, "%s is not stored", zn[v]);
        if (v == 0)
            while (mono_ms() - t0 < 3000) kc_poll(50);
    }
    CHECK_MSG(store_bulk(st) == 1, "the fill is over %lld ms after the first pass: the case shows nothing", (long long)(mono_ms() - t0));
    while (store_bulk(st) != 0 && mono_ms() - t1 < 40000) kc_poll(50);
    const int64_t d = mono_ms() - t1;
    printf("    two passes that were not complete, the second %lld ms after the first: the unlogged fill %s %lld ms after the second\n", (long long)(t1 - t0), store_bulk(st) == 0 ? "ended" : "goes on", (long long)d);
    CHECK_MSG(store_bulk(st) == 0 && d >= 11500, "the unlogged fill %s %lld ms after the second pass (want an end after 12 s: the next view may be listed only then)", store_bulk(st) == 0 ? "ended" : "goes on", (long long)d);
}

/* phase 18: the name of a zone cannot be read and the database is written all the time: a pass follows the other, none is complete, and the time between two is shorter than that between two looks of the store.
 * Every pass runs over a tick, so the look of once a second never finds the time between two.  The fill is over all the same */
static void ks_passes(void) {
    pz_t z;
    kdb_msg_t m;
    store_t *st = db_store_handle();
    char one[1][32] = { "kp0.test." };
    if (&db_store_test_bulk_short_max_ms != NULL) db_store_test_bulk_short_max_ms = 1000;
    memset(&z, 0, sizeof(z));
    z.sid = ++g_ksid;
    snprintf(z.name, sizeof(z.name), "%s", one[0]);
    z.kind = KDB_ZK_PRIMARY;
    z.stamped = true;
    z.gen = 1;
    z.time = 10;
    int64_t t0 = 0, gap = 0, ended = mono_ms();
    int n = 0;
    while (n == 0 || (store_bulk(st) != 0 && mono_ms() - t0 < 20000)) {
        p_batch_begin(g_ka[0], &g_ke, g_kbid, KDB_BATCH_FULL, 0);
        p_manifest_begin(g_ka[0], &g_ke, g_kbid, 1, ++g_kcur, true);
        if (n && mono_ms() - ended > gap) gap = mono_ms() - ended;
        const int64_t tick = atomic_load(&db_store_test_tick_ms);
        if (n) for (const int64_t t = mono_ms(); atomic_load(&db_store_test_tick_ms) == tick && mono_ms() - t < 5000;) kc_poll(10);      /* (the pass reads the list until after the next tick) */
        p_manifest_page(g_ka[0], &g_ke, g_kbid, 0, &z, 1);
        p_manifest_end(g_ka[0], &g_ke, g_kbid, 1, 1, g_kcur, false);
        p_batch_end(g_ka[0], &g_ke, g_kbid++, 1, 0);
        const bool ok = p_result(&g_kmain, &m, STORE_IO_WAIT_MS);
        ended = mono_ms();
        CHECK_MSG(ok, "pass %d has no answer", n + 1);
        if (!ok) return;
        if (n++ == 0) {
            const int left = kv_store(one, &z.sid, 1, 1, NULL, 20000);
            CHECK_MSG(left == 0, "%s is not stored", one[0]);
            CHECK_MSG(store_bulk(st) == 1, "store_bulk %d after the first pass (want 1): the case shows nothing", store_bulk(st));
            t0 = mono_ms();
        }
        for (const int64_t t = mono_ms(); mono_ms() - t < 1500 && mono_ms() - atomic_load(&db_store_test_tick_ms) < 800;) kc_poll(10);      /* (the next one begins before the next tick) */
    }
    const int64_t d = mono_ms() - t0;
    printf("    %d passes, none complete, at most %lld ms between two: the unlogged fill %s after %lld ms\n", n, (long long)gap, store_bulk(st) == 0 ? "ended" : "goes on", (long long)d);
    CHECK_MSG(store_bulk(st) == 0, "the store has no journal %lld ms after its zone was stored, while a pass follows the other", (long long)d);
    CHECK_MSG(n <= 10, "the unlogged fill ended after %d passes, one a second (want 10 at the most: it is looked at between them, whatever the step of the two is)", n);
}

/* A version that waits in memory for the store (the disk did not take it) is the old database's when the view gets another one: it is not written over what the new one lists, with the same stamp */
static void ks_moved(void) {
    static server_config_t mcfg;
    const char *const zn = "mv1.test.";
    kdb_msg_t m;
    store_zone_t z;
    printf("  -- moved: a version waits for the store, and the view gets another database\n");
    const int64_t s = kc_new(zn, 1);
    atomic_store(&g_kw_err, -EIO);
    kc_pri(zn, s, 2);
    kc_send_pri(kc_want(zn, 10000), s, 2);
    int a = KC_DROP;
    CHECK_MSG(kc_until(zn, 82, 10000, &a), "%s (want 192.0.2.82)", kc_str(a));
    mcfg = g_kcfg;
    mcfg.generation++;
    mcfg.database.database_file = strdup("/nonexistent/moved.db");
    atomic_store_explicit(&g_config_db.active, &mcfg, memory_order_release);
    db_ingest_config_changed();
    while (ch_next(&g_kmain, &m, ANSWER_WAIT_MS) && m.type != KDB_T_CONFIG) {}
    CHECK(m.type == KDB_T_CONFIG);
    kc_pri(zn, s, 2);
    kc_req_t *r = kc_want(zn, 10000);
    atomic_store(&g_kw_err, 0);
    kc_poll(8000);                                                       /* (a window: the write would be made again after 1, 2, 4 seconds) */
    CHECK_MSG(kc_rec(zn, &z) && z.serial == 1 && (z.flags & STORE_F_STALE), "the version of the old database was written: %s", kc_recstr(zn));
    if (!r) r = kc_want(zn, 1000);
    kc_send_pri(r, s, 3);
    CHECK_MSG(kw_stored(zn, 3, 10000) && kc_until(zn, 83, 5000, &a), "the new database's version: %s, %s", kc_recstr(zn), kc_str(a));
}

/* a body that was begun and does not go on: the stream is closed after the time a zone may stand still, not before and not much later (the last case of its process: there is no fetch stream after it) */
static void ks_stall(void) {
    const char *const zn = "zs1.test.";
    const int64_t s = ++g_ksid, was = g_ing_zone_stall_ms;
    printf("  -- stall: a body stops in the middle\n");
    kc_pri(zn, s, 1);
    kc_req_t *const r = kc_want(zn, 10000);
    CHECK_MSG(r != NULL, "%s was not asked for", zn);
    if (!r) return;
    r->done = true;
    zone_image_t *img = zone_img(zn, 1);
    zi_zone_msgs(&g_ke, 0, zn, s, 1, img, r->id, NULL, NULL, 0, 1);
    zone_image_free(img);
    CHECK(!g_ke.err);
    g_ing_zone_stall_ms = 1000;
    const int64_t t0 = mono_ms();
    CHECK(write(g_kf[0], g_ke.buf, g_ke.len / 2) > 0);                   /* (its ZONE_BEGIN is in it) */
    kdb_enc_reset(&g_ke);
    const int64_t t1 = mono_ms();
    char c;
    bool eof = false;
    while (!eof && mono_ms() - t1 < 10000) {
        kc_poll(20);
        eof = recv(g_kf[0], &c, 1, MSG_PEEK | MSG_DONTWAIT) == 0;
        if (eof) break;
        usleep(5000);
    }
    const int64_t t2 = mono_ms();
    g_ing_zone_stall_ms = was;
    CHECK_MSG(eof && t2 - t0 >= 990 && t2 - t1 <= 2500, "the fetch stream was closed %d, %lld ms after the last of the body (want 1, 1 s)", eof, (long long)(t2 - t1));
}

/* phase 24: a zone of the store that is not in memory changes, and a query brings it into memory while the new version is committed: before its record is written (the old version is attached), or after it (the new one).
 * The NOTIFY is for the change of the record: exactly one for another serial, none for the same, whatever the query did.  (Before: none in both cases, the secondaries found the change at their next refresh) */
static _Atomic int g_kwin_at, g_kwin_hits;                               /* -1: no query; 0, 1: the moment (dbreg_test_commit_window_hook); the zones that it brought in */
static const char *g_kwin_zone;
static void kwin_hook(int where, const char *view, const char *name) {
    if (where != atomic_load(&g_kwin_at) || strcmp(name, g_kwin_zone) != 0 || atomic_load(&g_kwin_hits) != 0) return;
    db_store_attach_zone(view, name);
    for (int i = 0; i < 20000 && !in_memory(name); i++) usleep(1000);
    atomic_store(&g_kwin_hits, in_memory(name) ? 1 : -1);
}
static uint64_t kwin_queued(void) {
    uint64_t q, d;
    dbreg_notify_stats(&q, &d);
    return q;
}
/* the NOTIFYs since n0: `want` of them are waited for, then nothing more may come for a while; all are for the zone */
static void kwin_check(const char *what, const char *zone, uint64_t n0, int want) {
    char v[KARIDNS_VIEW_NAME_MAX], z[256];
    for (int i = 0; i < 2000 && kwin_queued() - n0 < (uint64_t)want; i++) usleep(5000);
    kc_poll(300);
    int n = 0, other = 0;
    while (dbreg_notify_pop(v, sizeof(v), z, sizeof(z))) {
        if (strcmp(z, zone) == 0 && strcmp(v, "default") == 0) n++;
        else other++;
    }
    CHECK_MSG(n == want && other == 0 && kwin_queued() - n0 == (uint64_t)want, "%s: %d NOTIFY(s) for %s (want %d), %d for others", what, n, zone, want, other);
}
static void kwin_cases(void) {
    static const struct { const char *what; uint32_t from, to; int want; } cs[] = {
        { "a higher serial", 1, 2, 1 }, { "the same serial, another stamp", 2, 2, 0 }, { "a serial that goes back", 5, 3, 1 }, { "a serial that wraps", 4294967295u, 1, 1 } };
    static const char *const when[] = { "no query", "a query before the record is written", "a query after it" };
    char zn[32], what[160], v[KARIDNS_VIEW_NAME_MAX], z[256];
    store_zone_t rec;
    atomic_store(&dbreg_test_commit_window_hook, kwin_hook);
    for (int c = 0; c < 4; c++)
        for (int w = -1; w <= 1; w++) {
            snprintf(zn, sizeof(zn), "nw%d%d.test.", c, w + 1);
            snprintf(what, sizeof(what), "%s, %s", cs[c].what, when[w + 1]);
            atomic_store(&g_kwin_at, -1);
            const int64_t s = kc_new(zn, cs[c].from);
            while (dbreg_notify_pop(v, sizeof(v), z, sizeof(z))) {}
            kc_pri(zn, s, 2);
            kc_req_t *const r = kc_want(zn, 10000);
            CHECK_MSG(r != NULL, "%s: %s was not asked for", what, zn);
            const uint64_t n0 = kwin_queued();
            g_kwin_zone = zn;
            atomic_store(&g_kwin_hits, 0);
            atomic_store(&g_kwin_at, w);
            kc_send_pri(r, s, cs[c].to);
            bool st = false;
            for (int i = 0; i < 4000 && !((st = kc_rec(zn, &rec) && rec.state == STORE_STATE_STORED && rec.serial == cs[c].to && rec.stamp_gen == 2 && !(rec.flags & STORE_F_STALE)) && (w < 0 || atomic_load(&g_kwin_hits) != 0)); i++) kc_poll(5);      /* (the record is written before the query of the second moment is over) */
            CHECK_MSG(st && (w < 0 || atomic_load(&g_kwin_hits) == 1), "%s: stored %d, the query brought the zone in: %d (want 1)", what, st, atomic_load(&g_kwin_hits));
            kwin_check(what, zn, n0, cs[c].want);
            atomic_store(&g_kwin_at, -1);
            kc_change(zn, s, KDB_CH_DELETE, 0, 0, false);
        }
    /* a zone that is new: its first version is no change, read for a query (an entry is made; the element waits for this body, and nothing else can attach the zone) or for nobody; and a name that was deleted is new again */
    for (int again = 0; again < 2; again++) {
        const int64_t s = ++g_ksid;
        const uint64_t n0 = kwin_queued();
        kc_pri("nwn.test.", s, 1);
        kc_req_t *const r1 = kc_want("nwn.test.", 10000);                /* (the fill's) */
        CHECK(r1 != NULL && park_fetch_request(0, "default", "nwn.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL));
        const int n = kc_count("nwn.test.");
        for (const int64_t t = mono_ms(); mono_ms() - t < 10000 && kc_count("nwn.test.") == n;) kc_poll(20);
        kc_req_t *const r2 = kc_open("nwn.test.");                       /* (the query's: it is installed as an entry) */
        kc_send_pri(r2, s, 7 + (uint32_t)again);
        CHECK_MSG(kw_stored("nwn.test.", 7 + (uint32_t)again, 10000) && r2 != r1 && wait_mem("nwn.test.", 10000), "a new zone: %s, in memory %d", kc_recstr("nwn.test."), in_memory("nwn.test."));
        kc_send_pri(r1, s, 7 + (uint32_t)again);
        kwin_check(again ? "a zone that was deleted and comes again" : "a new zone", "nwn.test.", n0, 0);
        kc_change("nwn.test.", s, KDB_CH_DELETE, 0, 0, false);
        drain_wakes();
    }
    /* the store does not take the version, and the old one is in memory by then: one NOTIFY at once, none when the disk works again and the version is written */
    {
        const int64_t s = kc_new("nwe.test.", 1);
        kc_pri("nwe.test.", s, 2);
        kc_req_t *const r = kc_want("nwe.test.", 10000);
        const uint64_t n0 = kwin_queued();
        int a = 0;
        g_kwin_zone = "nwe.test.";
        atomic_store(&g_kwin_hits, 0);
        atomic_store(&g_kwin_at, 0);
        atomic_store(&g_kw_err, -EIO);
        kc_send_pri(r, s, 2);
        for (int i = 0; i < 4000 && atomic_load(&g_kwin_hits) == 0; i++) kc_poll(5);      /* (no other query before that one: the zone would be in memory when the commit begins) */
        CHECK_MSG(kc_until("nwe.test.", 82, 10000, &a) && atomic_load(&g_kwin_hits) == 1, "a disk that fails: %s (want 192.0.2.82), the query brought the zone in: %d", kc_str(a), atomic_load(&g_kwin_hits));
        kwin_check("a disk that fails", "nwe.test.", n0, 1);
        atomic_store(&g_kwin_at, -1);
        const uint64_t n1 = kwin_queued();
        atomic_store(&g_kw_err, 0);
        CHECK_MSG(kw_stored("nwe.test.", 2, 70000), "the disk works again: %s", kc_recstr("nwe.test."));
        kwin_check("the disk works again", "nwe.test.", n1, 0);
        kc_change("nwe.test.", s, KDB_CH_DELETE, 0, 0, false);
    }
    atomic_store(&dbreg_test_commit_window_hook, NULL);
    /* a zone in memory changes: its NOTIFY is a mark of the entry until the control thread's tick, or until notify-delay is over: memory-limit does not take the zone (and the mark) meanwhile */
    {
        const int64_t s = kc_new("nwm.test.", 1);
        int a = 0;
        CHECK(attach_mem("nwm.test.", 10000));
        kc_pri("nwm.test.", s, 2);
        kc_send_pri(kc_want("nwm.test.", 10000), s, 2);
        CHECK_MSG(kc_until("nwm.test.", 82, 10000, &a) && kw_stored("nwm.test.", 2, 10000), "a zone in memory changes: %s", kc_str(a));
        const char *why = NULL;
        for (int i = 0; i < 100 && (zone_retire_process(true), why = dbreg_test_evict_why("default", "nwm.test.")) != NULL; i++) usleep(5000);
        CHECK_MSG(why && strstr(why, "NOTIFY") && in_memory("nwm.test."), "a zone whose NOTIFY waits was taken out of memory, and the NOTIFY went with it: %s", why ? why : "evicted");
        CHECK(notify_tick("nwm.test.") && evict_zone("nwm.test."));
        kc_change("nwm.test.", s, KDB_CH_DELETE, 0, 0, false);
    }
}

static int run_kind(int phase, const char *dir, const char *mode, const char *only) {
    printf("[a database primary becomes a secondary: phase %d, %s mode]\n", phase, mode);
    g_konly = only;
    if (phase == 4) atomic_store(&db_store_test_ho_fail[DBHO_UNDO], 1);   /* (the first write of the recovery fails: it is made again) */
    store_test_write_fault = kw_fault;                                   /* (set before the store has threads, and left: they say themselves whether something fails) */
    db_store_test_commit_hook = kt_commit_hook;                          /* (as that one) */
    atomic_store(&db_ingest_test_wr_gap_ms, 1);                          /* (the cases follow each other faster than a disk fails and works again) */
    store_test_fs_free = room_fs_free;
    atomic_store(&g_room_free, -1);
    g_ktwo = phase == 12 || phase == 13 || phase == 16 || phase == 17 || phase == 19 || phase == 20;
    g_kbulk = phase >= 13 && phase <= 20;
    kc_start(dir, mode);
    if (phase == 24) atomic_store(&g_kwin_at, -1);
    if (phase < 2 || phase == 3 || phase == 5 || phase == 7 || phase == 9 || phase == 12 || phase >= 13) kc_hello();
    if (phase == 0) {
        kc_cases();
        if (only) ku_cases();                                            /* (all of the cases: phases 21 and 22, and 23) */
        kc_late_cases();
        if (only) kw_cases();
        kt_cases();
        kw_review_cases();
    }
    else if (phase == 21) {
        g_kuntil = "slow-body";
        ku_cases();
    }
    else if (phase == 22) {
        g_kfrom = "slow-body";
        ku_cases();
        CHECK_MSG(!g_kfrom, "no case has the name %s: phase 22 ran nothing", g_kfrom);
    }
    else if (phase == 23) kw_cases();
    else if (phase == 24) {
        kwin_cases();
    }
    else if (phase == 7) kw_leave();
    else if (phase == 8) kw_restarted();
    else if (phase == 9) kt_leave();
    else if (phase == 10) kt_restarted();
    else if (phase == 11) kt_batch();
    else if (phase == 12) kv_cases();
    else if (phase == 13) {
        kv_fill();
        kv_late();
        kv_busy();
        kv_quiet(false);
        kv_quiet(true);
        kv_back();
        kv_anew();
        kv_lost();
    }
    else if (phase >= 14 && phase <= 16) ks_fill(phase != 14, phase == 16);
    else if (phase == 17) ks_gap();
    else if (phase == 18) {
        ks_passes();
        ks_moved();
        ks_stall();
    }
    else if (phase == 19 || phase == 20) ks_silent(phase == 19);
    else if (phase == 1) kc_leave();
    else if (phase == 3) kl_leave();
    else if (phase == 4) kl_restarted();
    else if (phase == 5) kn_leave();
    else if (phase == 6) kn_restarted();
    else kc_restarted();
    gc_end();
    printf("%d checks, %d failed\n", g_checks, g_failed);
    test_exit(g_failed ? 1 : 0);
}

/* ---- `test_db_store hide [map|copy]`: a zone of the database that karidns.conf hides, or shows again, while a commit of it is on its way.  The commits and the attaches looked at the configuration
 * before they took the registry's lock: a reconfiguration that was complete in between left a shown zone marked as hidden and out of the attach table (in memory, found by no query), and a hidden
 * one marked as shown.  dbreg_test_look_hook is called between the look and the lock: the reconfiguration comes in there. */
static server_config_t g_hcfg_plain, g_hcfg_hide, g_hcfg_re, g_hcfg_gone;
static _Atomic int g_hd_err;                                             /* the images that are written fail with it */
static int hd_fault(const char *op, uint32_t zid) {
    (void)zid;
    return strcmp(op, "put") == 0 ? atomic_load(&g_hd_err) : 0;
}
static uint64_t g_hgen;
static void hd_publish(server_config_t *c) {
    if (atomic_load(&g_config_db.active) == c) return;                   /* (in force already: it is read by other threads and is not written) */
    c->generation = ++g_hgen;
    atomic_store_explicit(&g_config_db.active, c, memory_order_release);
}
static void *hd_reconf_thread(void *p) {
    hd_publish(p);
    rebuild_zone_db_from_config(p, false);
    return NULL;
}
static void hd_reconf(server_config_t *c) {                              /* a complete reconfiguration, on a thread of its own, as the server's main thread makes it */
    pthread_t t;
    if (pthread_create(&t, NULL, hd_reconf_thread, c) == 0) pthread_join(t, NULL);
    else CHECK(!"pthread_create");
}
static int g_hooks;
static void hd_to_plain(void) { g_hooks++; hd_reconf(&g_hcfg_plain); }
static void hd_to_hide(void) { g_hooks++; hd_reconf(&g_hcfg_hide); }
static void hd_reuse(void) {                                             /* two reconfigurations: the second is made in the buffer of the one that was looked at (the server has two), and says something else */
    g_hooks++;
    hd_reconf(&g_hcfg_plain);
    CHECK(rcu_writer_wait_until_safe(rcu_writer_advance_epoch(), 60000));
    g_hcfg_re = g_hcfg_plain;
    hd_reconf(&g_hcfg_re);
}

static zone_db_entry_t *hd_entry(const char *zone, uint32_t serial) {
    zone_image_t *img = zone_img(zone, serial);
    zone_db_entry_t *e = db_ingest_new_entry("default", zone, NULL);
    zone_version_t *v = img ? zone_version_new_ext(img, dns_alloc_size(img, img->total_size), NULL, NULL) : NULL;
    CHECK(e && v);
    if (!e || !v) return NULL;
    atomic_store(&e->serial, serial);
    zone_install_version(e, v, NULL, false);
    return e;
}
static int hd_commit(const char *zone, int64_t sid, uint32_t serial, void (*hook)(void)) {
    uint8_t dg[32];
    bool shd = false;
    memset(dg, (int)serial, sizeof(dg));
    zone_db_entry_t *e = hd_entry(zone, serial);
    if (!e) return -1;
    dbreg_test_look_hook = hook;
    const int r = dbreg_commit("default", zone, e, true, sid, serial, dg, &shd);
    dbreg_test_look_hook = NULL;
    return r;
}
typedef struct { bool known, shadowed, attached, indexed, is_static; } hd_state_t;
static hd_state_t hd_state(const char *zone) {
    hd_state_t s = { 0 };
    dbreg_info_t in[2];
    dbdir_rec_t rec;
    s.known = dbreg_find_info("default", zone, in, 2) == 1;
    s.shadowed = s.known && in[0].shadowed;
    rcu_aux_read_lock();
    if (dbdir() && dbdir()->rec_get("default", zone, &rec)) s.attached = dbdir()->attach_get(rec.zid) != NULL;
    const zdir_elem_t *el = zdir_find_exact(snapshot_find_view(acquire_zone_snapshot(), "default"), zone);
    s.indexed = el != NULL;
    s.is_static = el && (el->kind & ZDIR_K_STATIC);
    rcu_aux_read_unlock();
    return s;
}
#define HD_FMT "known %d, marked hidden %d, in the attach table %d, in the index %d (karidns.conf's %d)"
#define HD_ARG(s) (s).known, (s).shadowed, (s).attached, (s).indexed, (s).is_static

/* A view gets another database.  Every zone has the same id and the stamp 0, 0 (karidns_ext.*.sql) or the same serial in all of them: the record is never the version of an entry until the source of now has listed the
 * zone, and it is from then on, also when its pass is cut off or held */
enum { TS_N = 6, TS_F = 1100 };
static db_recon_entry_t g_tse[TS_N + TS_F];
static int g_tsr[TS_N + TS_F];
static db_recon_end_t g_tso;
static uint64_t g_tsgen;
static void ts_source(server_config_t *c) {
    hd_reconf(c);
    g_tsgen = c->generation;
    db_recon_sources_refresh();
}
enum { TS_CUT, TS_INCOMPLETE, TS_END, TS_FORCE };
/* a pass that lists n zones from the first on, and how it ends; the results, a letter each: C changed (read again), - not */
static const char *ts_pass(int n, int end) {
    static char b[4][TS_N + 1];
    static int nb;
    char *const s = b[nb++ & 3], why[200];
    uint32_t zid[TS_N + TS_F];
    db_recon_batch_config(g_tsgen);
    CHECK(db_recon_begin("default", (uint64_t)n, end == TS_FORCE, why, sizeof(why)));
    db_recon_entry_n(g_tse, (size_t)n, g_tsr, zid);
    if (end == TS_CUT) db_recon_abort();
    else db_recon_end(end != TS_INCOMPLETE, 0, false, 0, NULL, 0, &g_tso);
    memset(s, 0, TS_N + 1);
    for (int i = 0; i < n && i < TS_N; i++) s[i] = g_tsr[i] == DBR_CHANGED || g_tsr[i] == DBR_NEW ? 'C' : g_tsr[i] < 0 ? 'E' : '-';
    return s;
}
static void ts_body(int i, bool refused) {                               /* what the loader read for the zone as its record asks for it: a body of serial 5, or "refused" */
    db_stamp_t a;
    CHECK(db_store_zone_stamp("default", g_tse[i].name, &a, NULL) && db_store_commit_begin("default", g_tse[i].name, &a) == DBC_OK);
    if (refused) db_store_mark_refused("default", g_tse[i].name, STORE_F_REJECTED_NEW, 0);
    else CHECK(hd_commit(g_tse[i].name, g_tse[i].source_id, 5, NULL) == 0);
    db_store_commit_end();
}
#define TS_WANT(got, want, what) do { const char *const g_ = (got); CHECK_MSG(strcmp(g_, want) == 0, "%s, %s: %s (want %s)", unst ? "serials" : "stamps", what, g_, want); } while (0)
static void run_two_sources(void) {
    static server_config_t ca, cb, cc;
    static char fill[TS_F][32];
    static const char *const zn[TS_N] = { "so0.test.", "so1.test.", "so2.test.", ".", "so4.test.", "so5.test." };      /* a stored zone, one without an image, one that is refused, one the store cannot name, a secondary, a catalog */
    store_zone_t z;
    printf("  [a view gets another source]\n");
    ca = cb = cc = g_hcfg_plain;
    cb.database.database_file = strdup("/nonexistent/b.db");
    cc.database.database_file = strdup("/nonexistent/c.db");
    for (int i = 0; i < TS_N + TS_F; i++) {
        if (i >= TS_N) snprintf(fill[i - TS_N], sizeof(fill[0]), "sf%d.test.", i);
        g_tse[i] = (db_recon_entry_t){ .source_id = 901 + i, .name = i < TS_N ? zn[i] : fill[i - TS_N], .kind = KDB_ZK_PRIMARY, .stamped = true };
    }
    g_tse[4].kind = KDB_ZK_SECONDARY;
    g_tse[5].kind = KDB_ZK_CATALOG;
    for (int unst = 0; unst < 2; unst++) {
        /* (an entry without a stamp: a zone with no image, a secondary and a catalog are a change each time, as ever) */
        #define W(stamps, serials) (unst ? serials : stamps)
        for (int i = 0; i < TS_N + TS_F; i++) {
            g_tse[i].stamped = !unst;
            g_tse[i].has_serial = unst;
            g_tse[i].serial = unst ? 5 : 0;
        }
        ts_source(&ca);
        (void)ts_pass(TS_N, TS_FORCE);
        ts_body(0, false);
        ts_body(2, false);
        TS_WANT(ts_pass(TS_N, TS_END), W("------", "-C--CC"), "the same source again");
        CHECK(!db_recon_mixed("default"));

        /* b: a body and a refusal before its list, a pass that is cut off, one that is not complete, an entry of a change, a body after the list */
        ts_source(&cb);
        CHECK(db_recon_mixed("default"));
        ts_body(0, false);
        ts_body(2, true);
        TS_WANT(ts_pass(2, TS_CUT), "CC", "b, cut off after two zones");
        CHECK(kc_rec(zn[0], &z) && z.state == STORE_STATE_STORED && (z.flags & STORE_F_STALE));      /* (the old image serves) */
        uint32_t zid;
        CHECK(db_recon_change("default", &g_tse[2], &zid) == DBR_CHANGED && kc_rec(zn[2], &z) && !(z.flags & STORE_F_REJECTED_NEW));
        ts_body(0, false);
        CHECK(kc_rec(zn[0], &z) && !(z.flags & STORE_F_STALE));
        TS_WANT(ts_pass(TS_N, TS_INCOMPLETE), W("---CCC", "-C-CCC"), "b, not complete");
        TS_WANT(ts_pass(TS_N, TS_INCOMPLETE), W("------", "-C--CC"), "b, not complete, again");
        CHECK(db_recon_mixed("default"));
        ts_body(2, true);

        /* to c, whose pass is cut off, and to a, the first one: every zone once */
        ts_source(&cc);
        TS_WANT(ts_pass(1, TS_CUT), "C", "c, cut off after one zone");
        ts_source(&ca);
        TS_WANT(ts_pass(TS_N, TS_END), "CCCCCC", "a after b and c");
        CHECK(!db_recon_mixed("default") && kc_rec(zn[2], &z) && !(z.flags & STORE_F_REJECTED_NEW));
        ts_body(0, false);
        ts_body(2, false);
        TS_WANT(ts_pass(TS_N, TS_END), W("------", "-C--CC"), "a again");

        /* the source before is still being listed: its entries are compared as ever */
        ts_source(&cb);
        g_tsgen--;
        TS_WANT(ts_pass(TS_N, TS_END), W("------", "-C--CC"), "the list of a, made before the change");
        CHECK(db_recon_mixed("default"));
        g_tsgen++;

        /* b lists so many zones fewer that nothing is deleted: the view stays mixed, b's zones are read once; the others are read again when a is back */
        ts_source(&ca);
        (void)ts_pass(TS_N + TS_F, TS_END);
        for (int i = 0; i < 3; i += 2) ts_body(i, false);
        ts_source(&cb);
        TS_WANT(ts_pass(TS_N, TS_END), "CCCCCC", "b, fewer zones");
        CHECK(g_tso.held && db_recon_mixed("default"));
        for (int i = 0; i < 3; i += 2) ts_body(i, false);
        TS_WANT(ts_pass(TS_N, TS_END), W("------", "-C--CC"), "b, fewer zones, again");
        ts_body(TS_N, true);                                             /* (a zone that only a has: b does not know it) */
        ts_source(&ca);
        TS_WANT(ts_pass(TS_N + TS_F, TS_END), "CCCCCC", "a after a pass that was held");
        CHECK(!g_tso.held && g_tsr[TS_N] == DBR_CHANGED && kc_rec(g_tse[TS_N].name, &z) && !(z.flags & STORE_F_REJECTED_NEW));
        #undef W
    }
    free(cb.database.database_file);
    free(cc.database.database_file);
}

static int run_hide(const char *dir, const char *mode) {
    printf("[a zone that karidns.conf hides or shows while a commit is on its way: %s mode]\n", mode);
    static const char *const names[] = { "hc1", "hc2", "hs1", "hs2", "hs3", "hx1", "hx2", "ha1", "ha2", "hn1", "hn2", "hw1", "hw2" };
    char sdir[600], conf[4096], msg[400];
    snprintf(sdir, sizeof(sdir), "%s/s", dir);
    store_test_write_fault = hd_fault;                                   /* (before the store has threads) */
    for (int k = 0; k < 3; k++) {
        int n = snprintf(conf, sizeof(conf),
                         "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; store \"%s\"; store-mode %s; "
                         "store-threads 2; store-hot-list no; }; };\n"
                         "view \"%s\" { match-clients { any; }; zone \"static.test\" { type master; };", sdir, mode, k == 2 ? "another" : "default");
        for (size_t i = 0; k == 1 && i < sizeof(names) / sizeof(names[0]); i++) n += snprintf(conf + n, sizeof(conf) - (size_t)n, " zone \"%s.test\" { type master; };", names[i]);
        (void)snprintf(conf + n, sizeof(conf) - (size_t)n, " };\n");
        CHECK(parse_named_conf(conf, k == 2 ? &g_hcfg_gone : k ? &g_hcfg_hide : &g_hcfg_plain) == 0);
    }
    park_register_worker(0, -1);
    memset(&g_wctx, 0, sizeof(g_wctx));
    g_query_bg_fetch = no_bg_fetch;
    g_query_bg_attach = no_bg_fetch;
    uint8_t dg[32];
    memset(dg, 5, sizeof(dg));
    hd_state_t s;
    /* -- without the store: the directory's element of a zone whose data stays out of memory (dbreg_commit_cold()) */
    hd_reconf(&g_hcfg_hide);
    dbreg_test_look_hook = hd_to_plain;
    CHECK(dbreg_commit_cold("default", "hc1.test.", 801, 5, dg, NULL) == 0);
    dbreg_test_look_hook = NULL;
    snapshot_apply_db_delta();
    s = hd_state("hc1.test.");
    CHECK_MSG(g_hooks == 1 && s.known && !s.shadowed && s.indexed && !s.is_static, "cold, shown again meanwhile: the look %d, " HD_FMT, g_hooks, HD_ARG(s));
    dbreg_test_look_hook = hd_to_hide;
    CHECK(dbreg_commit_cold("default", "hc2.test.", 802, 5, dg, NULL) == 0);
    dbreg_test_look_hook = NULL;
    snapshot_apply_db_delta();
    s = hd_state("hc2.test.");
    CHECK_MSG(g_hooks == 2 && s.known && s.shadowed && s.is_static, "cold, hidden meanwhile: the look %d, " HD_FMT, g_hooks, HD_ARG(s));
    hd_reconf(&g_hcfg_plain);
    /* (a registry that held many zones: its table of 2^19 buckets stays, see the end) */
    enum { HNZ = 270000 };
    int nbad = 0;
    char hzn[40];
    for (int i = 0; i < HNZ; i++) {
        snprintf(hzn, sizeof(hzn), "hb%d.test.", i);
        nbad += dbreg_commit_cold("default", hzn, 1000000 + i, 5, dg, NULL) != 0;
    }
    snapshot_apply_db_delta();
    for (int i = 0; i < HNZ; i++) {
        snprintf(hzn, sizeof(hzn), "hb%d.test.", i);
        nbad += dbreg_delete("default", hzn, 1000000 + i) != 1;
    }
    snapshot_apply_db_delta();
    CHECK(nbad == 0);

    CHECK(db_store_frontend_open(&g_hcfg_plain.database, false, (uid_t)-1, (gid_t)-1, msg, sizeof(msg)) && db_store_dir_fd() >= 0);
    CHECK(db_store_start(&g_hcfg_plain) && db_store_enabled() && dbdir() != NULL);
    /* -- a new version of a zone of the store (dbreg_commit_store()) */
    CHECK(hd_commit("hs1.test.", 811, 5, NULL) == 0 && evict_zone("hs1.test."));
    hd_reconf(&g_hcfg_hide);
    g_hooks = 0;
    CHECK(hd_commit("hs1.test.", 811, 6, hd_to_plain) == 0);
    s = hd_state("hs1.test.");
    int a = kc_ask("hs1.test.");
    CHECK_MSG(g_hooks == 1 && !s.shadowed && s.attached && a == 82, "a new version, shown again meanwhile: the look %d, %s (want 192.0.2.82), " HD_FMT, g_hooks, kc_str(a), HD_ARG(s));
    CHECK(hd_commit("hs2.test.", 812, 5, NULL) == 0);
    g_hooks = 0;
    CHECK(hd_commit("hs2.test.", 812, 6, hd_to_hide) == 0);
    s = hd_state("hs2.test.");
    CHECK_MSG(g_hooks == 1 && s.known && s.shadowed && !s.attached && s.is_static, "a new version, hidden meanwhile: the look %d, " HD_FMT, g_hooks, HD_ARG(s));
    /* (a hidden zone that is in memory stays there: its bytes are in the pinned total as long as it is hidden) */
    dbreg_cache_stats_t hp[4];
    dbreg_cache_stats(&hp[0]);
    hd_reconf(&g_hcfg_plain);
    a = kc_ask("hs2.test.");
    CHECK_MSG(a == 82, "shown again by the next reconfiguration: %s (want 192.0.2.82)", kc_str(a));
    dbreg_cache_stats(&hp[1]);
    hd_reconf(&g_hcfg_hide);
    dbreg_cache_stats(&hp[2]);
    hd_reconf(&g_hcfg_plain);
    dbreg_cache_stats(&hp[3]);
    printf("  pinned: %llu bytes with a zone hidden by its commit, %llu shown, %llu hidden by the configuration, %llu shown\n", (unsigned long long)hp[0].pinned_bytes, (unsigned long long)hp[1].pinned_bytes,
           (unsigned long long)hp[2].pinned_bytes, (unsigned long long)hp[3].pinned_bytes);
    CHECK_MSG(hp[0].pinned_bytes > 0 && hp[1].pinned_bytes == 0 && hp[2].pinned_bytes >= hp[0].pinned_bytes && hp[3].pinned_bytes == 0,
              "the pinned total: %llu bytes with a zone hidden by its commit, %llu shown, %llu hidden by the configuration, %llu shown (want > 0, 0, > 0, 0)", (unsigned long long)hp[0].pinned_bytes,
              (unsigned long long)hp[1].pinned_bytes, (unsigned long long)hp[2].pinned_bytes, (unsigned long long)hp[3].pinned_bytes);
    /* (one that the store does not have, of a view that the configuration has no more: it cannot leave memory) */
    atomic_store(&g_hd_err, -EIO);
    CHECK(hd_commit("hv1.test.", 814, 5, NULL) == 0);
    atomic_store(&g_hd_err, 0);
    snapshot_apply_db_delta();
    for (int k = 0; k < 4; k++) {
        if (k) hd_reconf(k & 1 ? &g_hcfg_gone : &g_hcfg_plain);
        dbreg_cache_stats(&hp[k]);
    }
    const char *hv = dbreg_test_evict_why("default", "hv1.test.");
    printf("  pinned: %llu bytes with a zone the store does not have, %llu without its view, %llu with it, %llu without; it can leave memory: %s\n", (unsigned long long)hp[0].pinned_bytes, (unsigned long long)hp[1].pinned_bytes,
           (unsigned long long)hp[2].pinned_bytes, (unsigned long long)hp[3].pinned_bytes, hv ? hv : "yes");
    CHECK_MSG(hv != NULL && hp[0].pinned_bytes == 0 && hp[1].pinned_bytes > 0 && hp[2].pinned_bytes == 0 && hp[3].pinned_bytes == hp[1].pinned_bytes,
              "the view of a zone is gone: the pinned total is %llu, %llu, %llu, %llu bytes (want 0, > 0, 0, > 0)", (unsigned long long)hp[0].pinned_bytes, (unsigned long long)hp[1].pinned_bytes,
              (unsigned long long)hp[2].pinned_bytes, (unsigned long long)hp[3].pinned_bytes);
    hd_reconf(&g_hcfg_plain);
    CHECK(dbreg_delete("default", "hv1.test.", 814) == 1);
    snapshot_apply_db_delta();
    dbreg_cache_stats(&hp[0]);
    CHECK_MSG(hp[0].pinned_bytes == 0, "the zone is deleted: %llu bytes are pinned", (unsigned long long)hp[0].pinned_bytes);
    hd_reconf(&g_hcfg_gone);                                             /* (and with none of them: nothing is charged, then and when one comes after the view is back) */
    hd_reconf(&g_hcfg_plain);
    atomic_store(&g_hd_err, -EIO);
    CHECK(hd_commit("hv2.test.", 815, 5, NULL) == 0);
    atomic_store(&g_hd_err, 0);
    snapshot_apply_db_delta();
    dbreg_cache_stats(&hp[0]);
    CHECK_MSG(hp[0].pinned_bytes == 0 && dbreg_delete("default", "hv2.test.", 815) == 1, "a zone that came after its view was back: %llu bytes are pinned", (unsigned long long)hp[0].pinned_bytes);
    snapshot_apply_db_delta();
    CHECK(hd_commit("hs3.test.", 813, 5, NULL) == 0);
    g_hcfg_re = g_hcfg_hide;
    hd_reconf(&g_hcfg_re);
    g_hooks = 0;
    CHECK(hd_commit("hs3.test.", 813, 6, hd_reuse) == 0);
    s = hd_state("hs3.test.");
    a = kc_ask("hs3.test.");
    CHECK_MSG(g_hooks == 1 && !s.shadowed && s.attached && a == 82, "a new version, shown again by a configuration at the same address: the look %d, %s (want 192.0.2.82), " HD_FMT, g_hooks, kc_str(a), HD_ARG(s));
    hd_reconf(&g_hcfg_plain);
    /* -- a zone of the heap directory beside the store: a secondary (dbreg_commit_x()) */
    for (int k = 0; k < 2; k++) {
        const char *zn = k ? "hx2.test." : "hx1.test.";
        hd_reconf(k ? &g_hcfg_plain : &g_hcfg_hide);
        zone_db_entry_t *e = hd_entry(zn, 5);
        bool shd = false;
        if (!e) continue;
        e->kind = ZONE_KIND_SECONDARY;
        e->is_secondary = true;
        g_hooks = 0;
        dbreg_test_look_hook = k ? hd_to_hide : hd_to_plain;
        CHECK(dbreg_commit("default", zn, e, true, 821 + k, 5, dg, &shd) == 0);
        dbreg_test_look_hook = NULL;
        snapshot_apply_db_delta();
        s = hd_state(zn);
        if (k == 0) CHECK_MSG(g_hooks == 1 && s.known && !s.shadowed && s.indexed && !s.is_static, "a secondary, shown again meanwhile: the look %d, " HD_FMT, g_hooks, HD_ARG(s));
        else CHECK_MSG(g_hooks == 1 && s.known && s.shadowed && s.is_static, "a secondary, hidden meanwhile: the look %d, " HD_FMT, g_hooks, HD_ARG(s));
    }
    /* -- the attach of a stored zone, alone (dbreg_attach_store()) and in a batch (dbreg_attach_store_n()) */
    for (int k = 0; k < 4; k++) {
        static const char *const zone[4] = { "ha1.test.", "ha2.test.", "hn1.test.", "hn2.test." };
        const char *zn = zone[k];
        const bool to_hide = k & 1, batch = k >= 2;
        hd_reconf(&g_hcfg_plain);
        CHECK(hd_commit(zn, 831 + k, 5, NULL) == 0 && evict_zone(zn));
        if (!to_hide) hd_reconf(&g_hcfg_hide);
        dbdir_rec_t rec;
        CHECK(dbdir()->rec_get("default", zn, &rec));
        zone_db_entry_t *e = entry_from_store(db_store_handle(), zn, 5);
        CHECK(e != NULL);
        if (!e) continue;
        dbreg_att_item_t it = { .view = "default", .name = zn, .rec = &rec, .entry = e, .bg = false, .result = DBREG_ATT_NOT };
        g_hooks = 0;
        dbreg_test_look_hook = to_hide ? hd_to_hide : hd_to_plain;
        if (batch) dbreg_attach_store_n(&it, 1);
        else it.result = dbreg_attach_store("default", zn, &rec, e, false, NULL, NULL);
        dbreg_test_look_hook = NULL;
        CHECK_MSG(it.result == DBREG_ATT_STARTED, "the attach of %s: %d", zn, it.result);
        if (it.result != DBREG_ATT_STARTED) free_zone_db_entry(e);
        s = hd_state(zn);
        a = kc_ask(zn);
        if (!to_hide) CHECK_MSG(g_hooks == 1 && !s.shadowed && s.attached && a == 81, "an attach%s, shown again meanwhile: the look %d, %s (want 192.0.2.81), " HD_FMT, batch ? " of a batch" : "", g_hooks, kc_str(a), HD_ARG(s));
        else CHECK_MSG(g_hooks == 1 && s.known && s.shadowed && !s.attached && s.is_static, "an attach%s, hidden meanwhile: the look %d, " HD_FMT, batch ? " of a batch" : "", g_hooks, HD_ARG(s));
    }
    /* -- the configuration that hides the zones is published, the zones are still being rebuilt (zone files are read in that time): the zones of the database are the ones that are served */
    hd_reconf(&g_hcfg_plain);
    CHECK(hd_commit("hw1.test.", 841, 5, NULL) == 0 && hd_commit("hw2.test.", 842, 5, NULL) == 0 && evict_zone("hw2.test."));
    {                                                                    /* (a delta is published in between: its snapshot is a copy, of the same configuration) */
        zone_db_entry_t *e = hd_entry("hx3.test.", 5);
        bool shd = false;
        if (e) {
            e->kind = ZONE_KIND_SECONDARY;
            e->is_secondary = true;
            CHECK(dbreg_commit("default", "hx3.test.", e, true, 823, 5, dg, &shd) == 0 && snapshot_apply_db_delta() > 0);
        }
    }
    hd_publish(&g_hcfg_hide);
    CHECK(hd_commit("hw1.test.", 841, 6, NULL) == 0);
    a = kc_ask("hw1.test.");
    const int a2 = kc_ask_cold("hw2.test.");
    s = hd_state("hw1.test.");
    CHECK_MSG(a == 82, "a new version before the zones are rebuilt: %s (want 192.0.2.82), " HD_FMT, kc_str(a), HD_ARG(s));
    s = hd_state("hw2.test.");
    CHECK_MSG(a2 == 81, "an attach before the zones are rebuilt: %s (want 192.0.2.81), " HD_FMT, kc_str(a2), HD_ARG(s));
    rebuild_zone_db_from_config(&g_hcfg_hide, false);
    s = hd_state("hw1.test.");
    CHECK_MSG(s.shadowed && s.is_static, "the zones rebuilt: " HD_FMT, HD_ARG(s));
    hd_reconf(&g_hcfg_plain);
    a = kc_ask("hw1.test.");
    CHECK_MSG(a == 82 && kc_ask_cold("hw2.test.") == 81, "shown again: %s (want 192.0.2.82), %s (want 192.0.2.81)", kc_str(a), kc_str(kc_ask("hw2.test.")));
    /* -- a name that the store has for another domain, and an image that cannot be written: that domain's record and image stay */
    store_zone_t oz;
    CHECK(hd_commit("ho1.test.", 851, 5, NULL) == 0 && evict_zone("ho1.test.") && kc_rec("ho1.test.", &oz) && oz.state == STORE_STATE_STORED);
    atomic_store(&g_hd_err, -EIO);
    (void)hd_commit("ho1.test.", 852, 6, NULL);
    CHECK_MSG(kc_rec("ho1.test.", &oz) && oz.state == STORE_STATE_STORED && oz.source_id == 851 && oz.serial == 5, "another domain's version could not be written, and the record of the first is %s, domain %lld (want STORED, serial 5, domain 851)",
              kc_recstr("ho1.test."), (long long)oz.source_id);
    /* -- zones that the store does not have, in a directory that is nearly empty: a round does not go through all of its buckets under the lock */
    enum { HL = 12 };
    for (int i = 0; i < HL; i++) {
        snprintf(hzn, sizeof(hzn), "hl%d.test.", i);
        CHECK(hd_commit(hzn, 861 + i, 5, NULL) == 0);
    }
    atomic_store(&g_hd_err, 0);
    snapshot_apply_db_delta();
    usleep(300000);                                                      /* (the least time in memory) */
    dbreg_cache_set_limit(1000);
    int rounds = 0, in = HL;
    while (in > 0 && rounds < 200) {
        (void)dbreg_cache_round();
        zone_retire_process(true);
        rounds++;
        in = 0;
        for (int i = 0; i < HL; i++) {
            snprintf(hzn, sizeof(hzn), "hl%d.test.", i);
            in += in_memory(hzn);
        }
    }
    dbreg_cache_set_limit(0);
    run_two_sources();
    printf("  %d zones of the heap directory in 524288 buckets: out of memory after %d rounds\n", HL, rounds);
    CHECK_MSG(in == 0 && rounds >= 3, "%d of %d zones are in memory after %d rounds (want 0, after 3 or more: a round looks at 160000 buckets)", in, HL, rounds);
    gc_end();
    printf("%d checks, %d failed\n", g_checks, g_failed);
    test_exit(g_failed ? 1 : 0);
}

/* One part, on a new store of its own.  0: the cases, 1: the restart (phases 1 and 2 on one store), 2: hide, 3: the writes that fail and a restart (phases 3 and 4), 4: back to a primary and a
 * restart (phases 5 and 6), 5: the write of a new primary fails and a restart (7 and 8), 6: what a third review found and a restart (9 and 10), 7: a loader without the store protocol (11), 8: two
 * views with a database each (12), 9 to 16: the unlogged first fill (13 to 20), 17 to 19: the cases of part 0 that wait for long (21 to 23). */
#define KIND_PARTS 21
static int kind_part(const char *self, int part, const char *mode, const char *only) {
    static const struct { int first, last; } ph_of[KIND_PARTS] = { { 0, 0 }, { 1, 2 }, { 0, -1 }, { 3, 4 }, { 5, 6 }, { 7, 8 }, { 9, 10 }, { 11, 11 }, { 12, 12 }, { 13, 13 }, { 14, 14 }, { 15, 15 }, { 16, 16 }, { 17, 17 }, { 18, 18 }, { 19, 19 }, { 20, 20 }, { 21, 21 }, { 22, 22 }, { 23, 23 }, { 24, 24 } };
    const char *tmp = getenv("TMPDIR");
    int bad = 0;
    char dir[600], cmd[1000];
    if (part < 0 || part >= KIND_PARTS) return 1;
    snprintf(dir, sizeof(dir), "%s/test_db_store_kind.XXXXXX", tmp && *tmp ? tmp : "/tmp");
    if (!mkdtemp(dir)) { perror("mkdtemp"); return 1; }
    for (int ph = ph_of[part].first; ph <= ph_of[part].last; ph++) {
        snprintf(cmd, sizeof(cmd), "%s kindph %s %s %d%s%s", self, dir, mode, ph, only ? " " : "", only ? only : "");
        if (run_part(cmd) != 0) bad++;
    }
    if (part == 2) {
        snprintf(cmd, sizeof(cmd), "%s hideph %s %s", self, dir, mode);
        if (run_part(cmd) != 0) bad++;
    }
    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    (void)!system(cmd);
    return bad ? 1 : 0;
}

/* The parts in processes of their own (what: NULL both, "kind" or "hide"; mode: NULL both; only: one case of the first).  They wait for most of their time (a loader that is silent, a retry), and one
 * after the other they took 24 minutes: so TEST_DB_STORE_JOBS of them (default 6) run at a time, the long ones first.  What each writes is printed when it has ended, in the order of the start. */
static int kind_main(const char *self, const char *what, const char *mode, const char *only) {
    static const int order[KIND_PARTS] = { 0, 18, 17, 19, 9, 8, 15, 13, 14, 16, 10, 11, 12, 5, 6, 1, 3, 4, 20, 7, 2 };
    if (only) {                                                           /* (`kind MODE lost`, `kind MODE native-restart`: one part alone) */
        const int one = strcmp(only, "lost") == 0 ? 3 : strcmp(only, "native-restart") == 0 ? 4 : strcmp(only, "write-restart") == 0 ? 5 : strcmp(only, "review-restart") == 0 ? 6 : strcmp(only, "batch") == 0 ? 7 : strcmp(only, "two-views") == 0 ? 8 : strcmp(only, "fill-away") == 0 ? 9 : strcmp(only, "fill-short") == 0 ? 10 : strcmp(only, "fill-refused") == 0 ? 11 : strcmp(only, "fill-one-view") == 0 ? 12 : strcmp(only, "fill-gap") == 0 ? 13 : strcmp(only, "fill-passes") == 0 ? 14 : strcmp(only, "fill-silent") == 0 ? 15 : strcmp(only, "fill-silent-all") == 0 ? 16 : 0;
        return kind_part(self, one, mode ? mode : "map", only);
    }
    extern char **environ;
    struct { pid_t pid; int rc; int part; const char *mode; char out[600]; } job[2 * KIND_PARTS];
    int njob = 0, started = 0, running = 0, printed = 0, bad = 0;
    for (int i = 0; i < KIND_PARTS; i++) {
        if (what && strcmp(what, order[i] == 2 ? "hide" : "kind") != 0) continue;
        for (int m = 0; m < 2; m++) {
            const char *md = m ? "copy" : "map";
            if (mode && strcmp(mode, md) != 0) continue;
            job[njob].part = order[i];
            job[njob++].mode = md;
        }
    }
    const char *e = getenv("TEST_DB_STORE_JOBS"), *tmp = getenv("TMPDIR");
    const int max = e && atoi(e) > 0 ? atoi(e) : 6;
    char dir[500];
    snprintf(dir, sizeof(dir), "%s/test_db_store_out.XXXXXX", tmp && *tmp ? tmp : "/tmp");
    if (!mkdtemp(dir)) { perror("mkdtemp"); return 1; }
    fflush(stdout);
    while (printed < njob) {
        while (started < njob && running < max) {
            char part[12];
            snprintf(part, sizeof(part), "%d", job[started].part);
            snprintf(job[started].out, sizeof(job[started].out), "%s/%d", dir, started);
            char *av[] = { (char *)(uintptr_t)self, (char *)(uintptr_t)"kindpart", (char *)(uintptr_t)job[started].mode, part, NULL };
            posix_spawn_file_actions_t fa;
            posix_spawn_file_actions_init(&fa);
            posix_spawn_file_actions_addopen(&fa, 1, job[started].out, O_WRONLY | O_CREAT | O_TRUNC, 0600);
            posix_spawn_file_actions_adddup2(&fa, 1, 2);
            const int err = posix_spawnp(&job[started].pid, self, &fa, NULL, av, environ);
            posix_spawn_file_actions_destroy(&fa);
            job[started].rc = -1;
            if (err != 0) { printf("  [FAIL] part %d, %s mode: not started: %s\n", job[started].part, job[started].mode, strerror(err)); job[started].pid = 0; job[started].rc = 1; }
            else running++;
            started++;
        }
        for (; printed < started && job[printed].pid == 0; printed++) {
            FILE *f = fopen(job[printed].out, "r");
            char line[4096];
            while (f && fgets(line, sizeof(line), f)) fputs(line, stdout);
            if (f) fclose(f);
            unlink(job[printed].out);
            if (job[printed].rc != 0) { printf("  [FAIL] part %d, %s mode: wait status 0x%x\n", job[printed].part, job[printed].mode, (unsigned)job[printed].rc); bad++; }
            fflush(stdout);
        }
        if (running == 0) continue;
        int rc = 0;
        const pid_t pid = waitpid(-1, &rc, 0);
        if (pid < 0 && errno != EINTR) { perror("waitpid"); return 1; }
        for (int i = 0; pid > 0 && i < started; i++) if (job[i].pid == pid) { job[i].pid = 0; job[i].rc = rc; running--; }
    }
    rmdir(dir);
    return bad ? 1 : 0;
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);                               /* (as the server does, dns_server_core.c: a write to a stream whose other end the test closed is EPIPE, not the end of the process; the parts inherit it) */
    zi_www_varies = 1;                                      /* (the www address of a zone follows its serial) */
    setvbuf(stdout, NULL, _IOLBF, 0);                       /* (a log that shows where the time goes, also through a pipe) */
    g_self = argv[0];
    if (argc < 2 || (strcmp(argv[1], "proto9") != 0 && strcmp(argv[1], "bulkearly") != 0)) pace_start();      /* (these two make a fork() whose child is the server: it starts the clock, a thread does not live on in it) */
    if (argc > 3 && strcmp(argv[1], "hot") == 0) return run_hot(argv[2], atoi(argv[3]));
    if (argc > 2 && strcmp(argv[1], "attab") == 0) return run_attab(argv[2]);
    if (argc > 1 && strcmp(argv[1], "s5") == 0) return run_s5(argc > 2 ? argv[2] : "map");
    if (argc > 1 && strcmp(argv[1], "heap") == 0) return run_heap(argc > 2 ? atoi(argv[2]) : 100000, argc > 3 ? argv[3] : "map");
    if (argc > 3 && strcmp(argv[1], "bulkearly") == 0) return run_bulkearly(atoi(argv[2]), argv[3]);
    if (argc > 2 && strcmp(argv[1], "room") == 0) return run_room(argv[2]);
    if (argc > 4 && strcmp(argv[1], "kindph") == 0) return run_kind(atoi(argv[4]), argv[2], argv[3], argc > 5 ? argv[5] : NULL);
    if (argc > 3 && strcmp(argv[1], "hideph") == 0) return run_hide(argv[2], argv[3]);
    if (argc > 3 && strcmp(argv[1], "kindpart") == 0) return kind_part(argv[0], atoi(argv[3]), argv[2], NULL);
    if (argc > 1 && (strcmp(argv[1], "kind") == 0 || strcmp(argv[1], "hide") == 0)) return kind_main(argv[0], argv[1], argc > 2 ? argv[2] : "map", argc > 3 ? argv[3] : NULL);
    if (argc > 2 && strcmp(argv[1], "proto12") == 0) return run_signer_hold(argv[2]);
    if (argc > 2 && strcmp(argv[1], "proto13") == 0) return run_signer_presign(argv[2]);
    if (argc > 2 && strncmp(argv[1], "proto", 5) == 0 && argv[1][5] == '3') return run_fixes(argv[2]);
    if (argc > 2 && strncmp(argv[1], "proto", 5) == 0 && argv[1][5] == '6') return run_stamp_race(argv[2]);
    if (argc > 2 && strncmp(argv[1], "proto", 5) == 0 && argv[1][5] == '7') return run_lookup_body(argv[2]);
    if (argc > 2 && strncmp(argv[1], "proto", 5) == 0 && argv[1][5] == '1' && argv[1][6] >= '0' && argv[1][6] <= '1') return run_bulkcut(argv[1][6] - '0' + 1, argv[2]);
    if (argc > 2 && strncmp(argv[1], "proto", 5) == 0 && argv[1][5] == '9') return run_bulkcut(0, argv[2]);
    if (argc > 2 && strncmp(argv[1], "proto", 5) == 0 && argv[1][5] == '8') return run_recon_thread(argv[2]);
    if (argc > 2 && strncmp(argv[1], "proto", 5) == 0 && (argv[1][5] == '4' || argv[1][5] == '5')) return run_settings(argv[1][5] - '0', argv[2]);
    if (argc > 2 && strncmp(argv[1], "proto", 5) == 0 && argv[1][5] >= '0' && argv[1][5] <= '2') return run_proto(argv[1][5] - '0', argv[2]);
    if (argc > 1) return run_mode(strcmp(argv[1], "copy") == 0 ? "copy" : "map");
    fill_thr_tests();
    if (lock_tests() != 0 || g_failed) { printf("%d checks, %d failed\n", g_checks, g_failed); return 1; }
    printf("lock file: %d checks\n", g_checks);
    /* the second mode is a second process: the ingest thread and the store are process wide */
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "%s copy", argv[0]);
    int rc = run_part(cmd);
    int rc2 = run_mode("map");
    int rc3 = proto_main(argv[0]);
    int rc6 = 0;
    {                                                       /* (0.7 first-fill latency: the fill begun at the start, a crash in it) */
        char bdir[600];
        const char *tmp = getenv("TMPDIR");
        snprintf(bdir, sizeof(bdir), "%s/test_db_store_be.XXXXXX", tmp && *tmp ? tmp : "/tmp");
        if (!mkdtemp(bdir)) rc6 = 1;
        for (int ph = 0; ph < 2 && !rc6; ph++) {
            snprintf(cmd, sizeof(cmd), "%s bulkearly %d %s", argv[0], ph, bdir);
            if (run_part(cmd) != 0) rc6 = 1;
        }
        snprintf(cmd, sizeof(cmd), "rm -rf %s", bdir);
        (void)!system(cmd);
    }
    {                                                       /* (0.7: the room that comes back after a full store) */
        char rdir[600];
        const char *tmp = getenv("TMPDIR");
        snprintf(rdir, sizeof(rdir), "%s/test_db_store_room.XXXXXX", tmp && *tmp ? tmp : "/tmp");
        if (!mkdtemp(rdir)) rc6 = 1;
        else {
            snprintf(cmd, sizeof(cmd), "%s room %s", argv[0], rdir);
            if (run_part(cmd) != 0) rc6 = 1;
            snprintf(cmd, sizeof(cmd), "rm -rf %s", rdir);
            (void)!system(cmd);
        }
    }
    snprintf(cmd, sizeof(cmd), "%s s5 map", argv[0]);
    int rc4 = run_part(cmd);
    snprintf(cmd, sizeof(cmd), "%s s5 copy", argv[0]);
    int rc5 = run_part(cmd);
    int rc7 = kind_main(argv[0], NULL, NULL, NULL);         /* (a primary that becomes a secondary; a zone that karidns.conf hides and shows; both modes) */
    return (rc != 0 || rc2 != 0 || rc3 != 0 || rc4 != 0 || rc5 != 0 || rc6 != 0 || rc7 != 0) ? 1 : 0;
}
